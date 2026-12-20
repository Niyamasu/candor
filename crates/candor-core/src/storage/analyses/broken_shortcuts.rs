//! Broken shortcuts (A6): parse each `.lnk` with the pure parser in `candor-fs-parsers`, then
//! probe the target with `PathProbe`. Broken means the target is on a mounted, fixed, local
//! volume and missing. The shell's link resolution is never used.
//!
//! What is never done: opening a cloud-only shortcut, probing a network target (no network
//! access anywhere), or probing a target whose path could not be decoded exactly (a miss
//! would prove nothing). Each of those gets its own state instead of a guess.

use std::path::{Component, Path, PathBuf};

use candor_fs_parsers::lnk::{self, LinkTarget, LnkError, MAX_LNK_BYTES, TargetKind};
use candor_os::{
    ContentHandle, ContentReader, EntryKind, MediaKind, OsError, OsOperation, PathProbe, PathState,
    ProgressStage,
};

use crate::error::CoreError;
use crate::storage::aggregate::is_file;
use crate::storage::issues::{ScanIssue, ScanIssueKind, ScanIssues};
use crate::storage::tree::{Node, NodeId, ScanTree, TreeError};
use crate::storage::{ProgressCounts, RunControl};

/// The extension that marks a shortcut file.
const SHORTCUT_EXTENSION: &str = "lnk";

/// What was found out about one shortcut.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ShortcutState {
    /// The target exists.
    Valid,
    /// The target is on a mounted, fixed, local volume and does not exist.
    Broken,
    /// The shortcut points at a shell item with no file-system path (for example a Control
    /// Panel item) or stores its path only in parts this parser does not read.
    NoTarget,
    /// The target path could not be decoded exactly, so it was not probed.
    InexactTarget,
    /// The target's volume is not mounted, so nothing can be said.
    VolumeNotMounted,
    /// The target is on media that is not fixed and local (network targets are never
    /// probed), so a miss would not be conclusive.
    NotFixedLocal(MediaKind),
    /// The probe could not decide (see the issue list).
    Undetermined,
    /// The file is not a valid shortcut.
    Unparseable(LnkError),
    /// The shortcut could not be read (see the issue list).
    Unreadable,
    /// The shortcut is a cloud-only file; reading it would download it.
    CloudOnly,
} // End of enum ShortcutState.

impl ShortcutState {
    /// The id of the message that describes this state (`storage.ftl`).
    #[must_use]
    pub fn message_id(&self) -> &'static str {
        match self {
            Self::Valid => "storage-shortcut-valid",
            Self::Broken => "storage-shortcut-broken",
            Self::NoTarget => "storage-shortcut-no-target",
            Self::InexactTarget => "storage-shortcut-inexact-target",
            Self::VolumeNotMounted => "storage-shortcut-volume-not-mounted",
            Self::NotFixedLocal(_) => "storage-shortcut-not-fixed-local",
            Self::Undetermined => "storage-shortcut-undetermined",
            Self::Unparseable(_) => "storage-shortcut-unparseable",
            Self::Unreadable => "storage-shortcut-unreadable",
            Self::CloudOnly => "storage-shortcut-cloud-only",
        } // End of match self.
    } // End of fn message_id.
} // End of impl ShortcutState.

/// One shortcut and its state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShortcutFinding {
    /// The shortcut file's node.
    pub node: NodeId,
    /// The target path, when one was found (relative targets resolved against the
    /// shortcut's folder).
    pub target: Option<PathBuf>,
    /// What was found out.
    pub state: ShortcutState,
} // End of struct ShortcutFinding.

/// The result of checking every shortcut in a tree.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ShortcutReport {
    /// Every shortcut checked, in creation order.
    pub shortcuts: Vec<ShortcutFinding>,
    /// Shortcuts or targets that could not be read or probed.
    pub issues: ScanIssues,
    /// True when the caller cancelled before every shortcut was checked.
    pub cancelled: bool,
} // End of struct ShortcutReport.

impl ShortcutReport {
    /// The broken shortcuts.
    pub fn broken(&self) -> impl Iterator<Item = &ShortcutFinding> {
        self.shortcuts
            .iter()
            .filter(|finding| finding.state == ShortcutState::Broken)
    } // End of fn broken.
} // End of impl ShortcutReport.

/// The two read-only services a shortcut check uses.
pub struct ShortcutSources<'a, R: ?Sized, P: ?Sized> {
    /// Reads shortcut files (refuses cloud placeholders).
    pub reader: &'a R,
    /// Checks targets by attributes only.
    pub probe: &'a P,
} // End of struct ShortcutSources.

impl<R: ?Sized, P: ?Sized> Clone for ShortcutSources<'_, R, P> {
    fn clone(&self) -> Self {
        *self
    } // End of fn clone.
} // End of impl Clone for ShortcutSources.

impl<R: ?Sized, P: ?Sized> Copy for ShortcutSources<'_, R, P> {}

impl<R: ?Sized, P: ?Sized> std::fmt::Debug for ShortcutSources<'_, R, P> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ShortcutSources")
            .finish_non_exhaustive()
    } // End of fn fmt.
} // End of impl Debug for ShortcutSources.

/// Checks every `.lnk` file in the tree.
///
/// # Errors
///
/// [`CoreError::Tree`] when a node's path cannot be rebuilt (a bug). Read and probe failures
/// are issues, not errors.
pub fn check_shortcuts<R: ContentReader + ?Sized, P: PathProbe + ?Sized>(
    tree: &ScanTree,
    sources: ShortcutSources<'_, R, P>,
    control: RunControl<'_>,
) -> Result<ShortcutReport, CoreError> {
    let mut report = ShortcutReport::default();
    let mut checked: u64 = 0;

    for id in tree.ids() {
        let is_cancelled = control.is_cancelled();

        if is_cancelled {
            report.cancelled = true;
            break;
        } // End of if is_cancelled.

        let is_candidate = is_shortcut(tree, id);

        if is_candidate {
            let path: PathBuf = tree.path(id).ok_or(TreeError::UnknownNode(id))?;
            let is_cloud = tree.node(id).is_some_and(is_cloud_node);
            let (target, state) = if is_cloud {
                (None, ShortcutState::CloudOnly)
            } else {
                read_and_probe(&path, sources, &mut report.issues)
            }; // End of if is_cloud.

            report.shortcuts.push(ShortcutFinding {
                node: id,
                target,
                state,
            });
            checked = checked.saturating_add(1);
            report_progress(control, checked, path);
        } // End of if is_candidate.
    } // End of for id.

    let counts = ProgressCounts {
        done: checked,
        total: None,
        bytes: 0,
    };

    control.report_finished(counts);
    Ok(report)
} // End of fn check_shortcuts.

/// Reports one checked shortcut.
fn report_progress(control: RunControl<'_>, checked: u64, path: PathBuf) {
    let counts = ProgressCounts {
        done: checked,
        total: None,
        bytes: 0,
    };

    control.report(ProgressStage::CheckingShortcuts, counts, Some(path));
} // End of fn report_progress.

/// True for a file whose name ends in `.lnk` (any case).
fn is_shortcut(tree: &ScanTree, id: NodeId) -> bool {
    let is_file_node = tree.node(id).is_some_and(is_file);
    let has_extension = tree.name(id).is_some_and(|name| {
        Path::new(name)
            .extension()
            .and_then(|extension| extension.to_str())
            .is_some_and(|extension| extension.eq_ignore_ascii_case(SHORTCUT_EXTENSION))
    });

    is_file_node && has_extension
} // End of fn is_shortcut.

/// True for a cloud-only node, whose content must never be opened.
fn is_cloud_node(node: &Node) -> bool {
    node.kind() == EntryKind::CloudPlaceholder || node.attributes().is_cloud_only()
} // End of fn is_cloud_node.

/// Reads and parses the shortcut, then classifies its target.
fn read_and_probe<R: ContentReader + ?Sized, P: PathProbe + ?Sized>(
    path: &Path,
    sources: ShortcutSources<'_, R, P>,
    issues: &mut ScanIssues,
) -> (Option<PathBuf>, ShortcutState) {
    let bytes: Vec<u8> = match read_shortcut(sources.reader, path) {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(too_large)) => return (None, ShortcutState::Unparseable(too_large)),
        Err(failure) => {
            issues.push(read_issue(path, &failure));
            return (None, ShortcutState::Unreadable);
        }
    }; // End of match read_shortcut.
    let target: LinkTarget = match lnk::parse(&bytes).map(|link| link.target()) {
        Ok(Some(target)) => target,
        Ok(None) => return (None, ShortcutState::NoTarget),
        Err(error) => return (None, ShortcutState::Unparseable(error)),
    }; // End of match parse.
    let target_path: PathBuf = resolve_target(path, &target);
    let state: ShortcutState = classify_target(sources.probe, &target, &target_path, issues);

    (Some(target_path), state)
} // End of fn read_and_probe.

/// Why a shortcut file could not be read.
#[derive(Debug)]
enum ReadFailure {
    /// The reader refused or failed.
    Os(OsError),
    /// The file ended before its reported size.
    Changed,
} // End of enum ReadFailure.

/// Reads a whole shortcut; an oversized one is a parse error, never read.
fn read_shortcut<R: ContentReader + ?Sized>(
    reader: &R,
    path: &Path,
) -> Result<Result<Vec<u8>, LnkError>, ReadFailure> {
    let mut handle: Box<dyn ContentHandle> = reader.open(path).map_err(ReadFailure::Os)?;
    let size: u64 = handle.size();
    let length: Option<usize> = usize::try_from(size)
        .ok()
        .filter(|length| *length <= MAX_LNK_BYTES);
    let Some(length) = length else {
        let reported: usize = usize::try_from(size).unwrap_or(usize::MAX);

        return Ok(Err(LnkError::TooLarge { length: reported }));
    }; // End of let-else length.
    let mut bytes: Vec<u8> = vec![0; length];

    fill(handle.as_mut(), &mut bytes)?;
    Ok(Ok(bytes))
} // End of fn read_shortcut.

/// Fills `bytes` from offset 0; a short read means the file changed.
fn fill(handle: &mut dyn ContentHandle, bytes: &mut [u8]) -> Result<(), ReadFailure> {
    let mut filled: usize = 0;

    loop {
        let rest: &mut [u8] = bytes.get_mut(filled..).ok_or(ReadFailure::Changed)?;
        let is_done = rest.is_empty();

        if is_done {
            break;
        } // End of if is_done.

        let offset: u64 = u64::try_from(filled).unwrap_or(u64::MAX);
        let read: usize = handle.read_at(offset, rest).map_err(ReadFailure::Os)?;
        let is_short = read == 0;

        if is_short {
            return Err(ReadFailure::Changed);
        } // End of if is_short.

        filled = filled.saturating_add(read);
    } // End of loop.

    Ok(())
} // End of fn fill.

/// The issue for a shortcut that could not be read.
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

/// The absolute target path: relative targets resolve against the shortcut's folder.
fn resolve_target(shortcut: &Path, target: &LinkTarget) -> PathBuf {
    let stored = PathBuf::from(&target.path);
    let is_relative = target.kind == TargetKind::Relative;

    if is_relative {
        let folder: &Path = shortcut.parent().unwrap_or(shortcut);

        normalize_lexically(&folder.join(stored))
    } else {
        stored
    } // End of if is_relative.
} // End of fn resolve_target.

/// Removes `.` and `..` components without touching the file system.
fn normalize_lexically(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();

    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            Component::Prefix(_) | Component::RootDir | Component::Normal(_) => {
                normalized.push(component.as_os_str());
            }
        } // End of match component.
    } // End of for component.

    normalized
} // End of fn normalize_lexically.

/// Decides the state of a parsed target, probing only local, exactly decoded paths.
fn classify_target<P: PathProbe + ?Sized>(
    probe: &P,
    target: &LinkTarget,
    target_path: &Path,
    issues: &mut ScanIssues,
) -> ShortcutState {
    let is_network = target.kind == TargetKind::Network;

    if is_network {
        return ShortcutState::NotFixedLocal(MediaKind::Network);
    } // End of if is_network.

    if !target.exact {
        return ShortcutState::InexactTarget;
    } // End of if not exact.

    match probe.path_state(target_path) {
        Ok(state) => state_from_probe(state),
        Err(error) => {
            issues.push(ScanIssue::from_os_error(target_path.to_path_buf(), &error));
            ShortcutState::Undetermined
        }
    } // End of match path_state.
} // End of fn classify_target.

/// Maps a probe answer to a shortcut state.
fn state_from_probe(state: PathState) -> ShortcutState {
    match state {
        PathState::Present(_) => ShortcutState::Valid,
        PathState::Missing => ShortcutState::Broken,
        PathState::VolumeNotMounted => ShortcutState::VolumeNotMounted,
        PathState::NotFixedLocal(media) => ShortcutState::NotFixedLocal(media),
        // PathState is non-exhaustive: a state added later cannot prove the target missing.
        _ => ShortcutState::Undetermined,
    } // End of match state.
} // End of fn state_from_probe.

#[cfg(test)]
mod tests;
