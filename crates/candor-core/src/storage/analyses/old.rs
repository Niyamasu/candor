//! Old files (A3): files whose last-write time is older than a configurable age, judged
//! against an injected clock.
//!
//! The clock is a parameter ([`AgeCriteria::now`]), so results never depend on when a test
//! runs. Last-access times are not used: file systems often do not maintain them. Files with
//! no last-write time are counted, never guessed.

use std::time::Duration;

use candor_os::FileTime;

use crate::storage::aggregate::{is_charged_elsewhere, is_file};
use crate::storage::tree::{Node, NodeId, ScanTree};

/// 100-nanosecond ticks per second, the `FileTime` unit.
const TICKS_PER_SECOND: u64 = 10_000_000;
/// Nanoseconds per tick.
const NANOS_PER_TICK: u64 = 100;
/// Seconds per day.
const SECONDS_PER_DAY: u64 = 86_400;

/// What counts as old.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgeCriteria {
    /// The current time (injected, so results are reproducible).
    pub now: FileTime,
    /// A file is old when its last write is at least this long before `now`.
    pub min_age: Duration,
} // End of struct AgeCriteria.

impl AgeCriteria {
    /// Old means not written for at least `days` days before `now`.
    #[must_use]
    pub fn days(now: FileTime, days: u64) -> Self {
        let seconds: u64 = days.saturating_mul(SECONDS_PER_DAY);

        Self {
            now,
            min_age: Duration::from_secs(seconds),
        }
    } // End of fn days.
} // End of impl AgeCriteria.

/// One old file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OldFile {
    /// The node.
    pub node: NodeId,
    /// Its last-write time.
    pub last_write: FileTime,
    /// How long before `now` it was last written.
    pub age: Duration,
    /// Logical size.
    pub logical: u64,
    /// Allocated size.
    pub allocated: u64,
} // End of struct OldFile.

/// The old files of a tree.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OldFilesReport {
    /// Old files, oldest first (ties: earlier node first).
    pub files: Vec<OldFile>,
    /// Sum of their logical sizes.
    pub total_logical: u64,
    /// Sum of their allocated sizes.
    pub total_allocated: u64,
    /// Files with no last-write time; their age is unknown.
    pub unknown_time: u64,
} // End of struct OldFilesReport.

/// Finds the files last written at least `criteria.min_age` before `criteria.now`.
/// Extra hard-link names are skipped; a last-write time after `now` counts as age 0.
#[must_use]
pub fn old_files(tree: &ScanTree, criteria: &AgeCriteria) -> OldFilesReport {
    let mut report = OldFilesReport::default();

    for id in tree.ids() {
        let Some(node) = tree.node(id) else {
            continue;
        }; // End of let-else node.
        let is_candidate = is_file(node) && !is_charged_elsewhere(node);

        if is_candidate {
            classify(&mut report, id, node, criteria);
        } // End of if is_candidate.
    } // End of for id.

    report
        .files
        .sort_by_key(|file| (file.last_write, file.node));
    report
} // End of fn old_files.

/// Adds one file to the report when it is old, or to the unknown count.
fn classify(report: &mut OldFilesReport, id: NodeId, node: &Node, criteria: &AgeCriteria) {
    let Some(last_write) = node.modified() else {
        report.unknown_time = report.unknown_time.saturating_add(1);
        return;
    }; // End of let-else last_write.
    let age: Duration = age_between(last_write, criteria.now);
    let is_old = age >= criteria.min_age;

    if is_old {
        report.total_logical = report.total_logical.saturating_add(node.logical_size());
        report.total_allocated = report.total_allocated.saturating_add(node.allocated_size());
        report.files.push(OldFile {
            node: id,
            last_write,
            age,
            logical: node.logical_size(),
            allocated: node.allocated_size(),
        });
    } // End of if is_old.
} // End of fn classify.

/// The time from `then` to `now`; zero when `then` is later.
#[must_use]
pub fn age_between(then: FileTime, now: FileTime) -> Duration {
    let ticks: u64 = now.0.saturating_sub(then.0);
    let seconds: u64 = ticks / TICKS_PER_SECOND;
    let remainder_nanos: u64 = (ticks % TICKS_PER_SECOND) * NANOS_PER_TICK;
    let nanos: u32 = u32::try_from(remainder_nanos).unwrap_or(0);

    Duration::new(seconds, nanos)
} // End of fn age_between.

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::tree::NodeData;
    use candor_os::{EntryKind, FileAttributes};
    use std::ffi::OsStr;

    const DAY: u64 = SECONDS_PER_DAY * TICKS_PER_SECOND;
    const NOW: FileTime = FileTime(1_000 * DAY);

    fn file(size: u64, modified: Option<FileTime>) -> NodeData {
        NodeData {
            kind: EntryKind::File,
            logical_size: size,
            allocated_size: size,
            attributes: FileAttributes::default(),
            modified,
            accessed: Some(NOW),
            link_count: 1,
        }
    }

    fn folder() -> NodeData {
        NodeData {
            kind: EntryKind::Directory,
            attributes: FileAttributes(FileAttributes::DIRECTORY),
            ..file(0, Some(FileTime(1)))
        }
    }

    #[test]
    fn files_at_or_past_the_age_are_old_oldest_first() {
        let mut tree = ScanTree::new();
        let root = tree.add_root(OsStr::new("R:\\"), &folder()).unwrap();
        let exactly = tree
            .add_child(
                root,
                OsStr::new("a"),
                &file(1, Some(FileTime(NOW.0 - 30 * DAY))),
            )
            .unwrap();
        let older = tree
            .add_child(
                root,
                OsStr::new("b"),
                &file(2, Some(FileTime(NOW.0 - 400 * DAY))),
            )
            .unwrap();
        tree.add_child(
            root,
            OsStr::new("c"),
            &file(4, Some(FileTime(NOW.0 - 29 * DAY))),
        )
        .unwrap();
        tree.add_child(root, OsStr::new("d"), &file(8, None))
            .unwrap();
        tree.add_child(
            root,
            OsStr::new("e"),
            &file(16, Some(FileTime(NOW.0 + DAY))),
        )
        .unwrap();

        let report = old_files(&tree, &AgeCriteria::days(NOW, 30));
        let nodes: Vec<NodeId> = report.files.iter().map(|file| file.node).collect();

        assert_eq!(nodes, vec![older, exactly]);
        assert_eq!(report.total_logical, 3);
        assert_eq!(report.unknown_time, 1);
        assert_eq!(
            report.files[1].age,
            Duration::from_secs(30 * SECONDS_PER_DAY)
        );
    }

    #[test]
    fn ages_never_go_negative() {
        assert_eq!(age_between(FileTime(10), FileTime(5)), Duration::ZERO);
        assert_eq!(
            age_between(FileTime(0), FileTime(15)),
            Duration::from_nanos(1_500)
        );
    }
} // End of mod tests.
