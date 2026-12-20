//! Scan issues: unreadable paths with the operation, the kind (access denied, sharing
//! violation, not found, path too long, cloud file not expanded, reparse point not followed,
//! last access not suppressed, other) and the OS code. Issues are reported, never skipped
//! silently; a folder with issues shows "at least N bytes".

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use candor_os::{Message, OsError, OsErrorKind, OsOperation};

/// Why a path could not be read completely.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum ScanIssueKind {
    /// The caller lacks the rights (for example, a deny ACE).
    AccessDenied,
    /// Another process holds the file open in a way that blocks this access.
    SharingViolation,
    /// The path disappeared between listing and reading.
    NotFound,
    /// The path is longer than the OS accepts even with long-path syntax.
    PathTooLong,
    /// A cloud placeholder: reading it would download it, so it was not read.
    CloudNotExpanded,
    /// A reparse point the link policy does not follow (a scan root that is a link).
    ReparseNotFollowed,
    /// The reader could not guarantee that the last-access time stays unchanged.
    LastAccessNotSuppressed,
    /// The file's size or content changed after the scan listed it.
    ChangedSinceScan,
    /// Any other failure; the OS code says more.
    Other,
} // End of enum ScanIssueKind.

impl ScanIssueKind {
    /// Every kind, in display order.
    pub const ALL: [Self; 9] = [
        Self::AccessDenied,
        Self::SharingViolation,
        Self::NotFound,
        Self::PathTooLong,
        Self::CloudNotExpanded,
        Self::ReparseNotFollowed,
        Self::LastAccessNotSuppressed,
        Self::ChangedSinceScan,
        Self::Other,
    ];

    /// Maps the portable OS failure class to an issue kind.
    #[must_use]
    pub fn from_os(kind: OsErrorKind) -> Self {
        match kind {
            OsErrorKind::AccessDenied | OsErrorKind::NeedsElevation => Self::AccessDenied,
            OsErrorKind::SharingViolation => Self::SharingViolation,
            OsErrorKind::NotFound => Self::NotFound,
            OsErrorKind::PathTooLong => Self::PathTooLong,
            OsErrorKind::CloudNotExpanded => Self::CloudNotExpanded,
            OsErrorKind::ReparseNotFollowed => Self::ReparseNotFollowed,
            OsErrorKind::LastAccessNotSuppressed => Self::LastAccessNotSuppressed,
            // OsErrorKind is non-exhaustive: kinds added later are reported as Other until
            // they get their own issue kind.
            _ => Self::Other,
        } // End of match kind.
    } // End of fn from_os.

    /// The id of the message that describes an issue of this kind (`storage.ftl`).
    #[must_use]
    pub fn message_id(self) -> &'static str {
        match self {
            Self::AccessDenied => "storage-issue-access-denied",
            Self::SharingViolation => "storage-issue-sharing-violation",
            Self::NotFound => "storage-issue-not-found",
            Self::PathTooLong => "storage-issue-path-too-long",
            Self::CloudNotExpanded => "storage-issue-cloud-not-expanded",
            Self::ReparseNotFollowed => "storage-issue-reparse-not-followed",
            Self::LastAccessNotSuppressed => "storage-issue-last-access-not-suppressed",
            Self::ChangedSinceScan => "storage-issue-changed-since-scan",
            Self::Other => "storage-issue-other",
        } // End of match self.
    } // End of fn message_id.
} // End of impl ScanIssueKind.

/// One path that could not be read completely.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanIssue {
    path: PathBuf,
    operation: OsOperation,
    kind: ScanIssueKind,
    code: Option<i32>,
} // End of struct ScanIssue.

impl ScanIssue {
    /// Creates an issue with no OS code.
    #[must_use]
    pub fn new(path: PathBuf, operation: OsOperation, kind: ScanIssueKind) -> Self {
        Self {
            path,
            operation,
            kind,
            code: None,
        }
    } // End of fn new.

    /// Creates the issue for an OS failure on `path`, keeping its operation and code.
    #[must_use]
    pub fn from_os_error(path: PathBuf, error: &OsError) -> Self {
        let kind: ScanIssueKind = ScanIssueKind::from_os(error.kind());

        Self {
            path,
            operation: error.operation(),
            kind,
            code: error.code(),
        }
    } // End of fn from_os_error.

    /// The path that could not be read.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    } // End of fn path.

    /// The operation that failed.
    #[must_use]
    pub fn operation(&self) -> OsOperation {
        self.operation
    } // End of fn operation.

    /// The issue kind.
    #[must_use]
    pub fn kind(&self) -> ScanIssueKind {
        self.kind
    } // End of fn kind.

    /// The raw OS code, when the OS gave one.
    #[must_use]
    pub fn code(&self) -> Option<i32> {
        self.code
    } // End of fn code.

    /// The localizable message for this issue, with the path as its `path` argument.
    #[must_use]
    pub fn message(&self) -> Message {
        let path_text: String = self.path.display().to_string();

        Message::new(self.kind.message_id()).with_arg("path", path_text)
    } // End of fn message.
} // End of impl ScanIssue.

/// The issues of one scan or analysis, in the order they were found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScanIssues {
    items: Vec<ScanIssue>,
} // End of struct ScanIssues.

impl ScanIssues {
    /// Creates an empty list.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    } // End of fn new.

    /// Adds an issue.
    pub fn push(&mut self, issue: ScanIssue) {
        self.items.push(issue);
    } // End of fn push.

    /// Adds every issue of `other`, keeping their order.
    pub fn append(&mut self, other: Self) {
        self.items.extend(other.items);
    } // End of fn append.

    /// The number of issues.
    #[must_use]
    pub fn len(&self) -> usize {
        self.items.len()
    } // End of fn len.

    /// True when nothing went wrong.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    } // End of fn is_empty.

    /// The issues, in the order they were found.
    pub fn iter(&self) -> std::slice::Iter<'_, ScanIssue> {
        self.items.iter()
    } // End of fn iter.

    /// The issues as a slice.
    #[must_use]
    pub fn as_slice(&self) -> &[ScanIssue] {
        &self.items
    } // End of fn as_slice.

    /// The number of issues of each kind that occurred, most frequent first (ties in
    /// [`ScanIssueKind::ALL`] order).
    #[must_use]
    pub fn counts_by_kind(&self) -> Vec<(ScanIssueKind, u64)> {
        let mut counts: HashMap<ScanIssueKind, u64> = HashMap::new();

        for issue in &self.items {
            *counts.entry(issue.kind).or_insert(0) += 1;
        } // End of for issue.

        let mut ordered: Vec<(ScanIssueKind, u64)> = ScanIssueKind::ALL
            .iter()
            .filter_map(|kind| counts.get(kind).map(|count| (*kind, *count)))
            .collect();

        ordered.sort_by_key(|(_, count)| std::cmp::Reverse(*count));
        ordered
    } // End of fn counts_by_kind.
} // End of impl ScanIssues.

impl<'a> IntoIterator for &'a ScanIssues {
    type Item = &'a ScanIssue;
    type IntoIter = std::slice::Iter<'a, ScanIssue>;

    fn into_iter(self) -> Self::IntoIter {
        self.items.iter()
    } // End of fn into_iter.
} // End of impl IntoIterator for &ScanIssues.

impl IntoIterator for ScanIssues {
    type Item = ScanIssue;
    type IntoIter = std::vec::IntoIter<ScanIssue>;

    fn into_iter(self) -> Self::IntoIter {
        self.items.into_iter()
    } // End of fn into_iter.
} // End of impl IntoIterator for ScanIssues.

#[cfg(test)]
mod tests {
    use super::*;
    use candor_os::OsTarget;

    #[test]
    fn os_errors_keep_operation_kind_and_code() {
        let error = OsError::new(
            OsOperation::ReadDirectory,
            OsTarget::Path(PathBuf::from("R:\\denied")),
            OsErrorKind::AccessDenied,
        )
        .with_code(5);

        let issue = ScanIssue::from_os_error(PathBuf::from("R:\\denied"), &error);

        assert_eq!(issue.kind(), ScanIssueKind::AccessDenied);
        assert_eq!(issue.operation(), OsOperation::ReadDirectory);
        assert_eq!(issue.code(), Some(5));
        assert_eq!(issue.path(), Path::new("R:\\denied"));
        assert_eq!(issue.message().id(), "storage-issue-access-denied");
    } // End of fn os_errors_keep_operation_kind_and_code.

    #[test]
    fn unmapped_os_kinds_become_other() {
        assert_eq!(
            ScanIssueKind::from_os(OsErrorKind::InvalidData),
            ScanIssueKind::Other
        );
        assert_eq!(
            ScanIssueKind::from_os(OsErrorKind::NeedsElevation),
            ScanIssueKind::AccessDenied
        );
    } // End of fn unmapped_os_kinds_become_other.

    #[test]
    fn counts_are_sorted_most_frequent_first() {
        let mut issues = ScanIssues::new();
        let denied = ScanIssue::new(
            PathBuf::from("a"),
            OsOperation::ReadDirectory,
            ScanIssueKind::AccessDenied,
        );
        let locked = ScanIssue::new(
            PathBuf::from("b"),
            OsOperation::ReadMetadata,
            ScanIssueKind::SharingViolation,
        );

        issues.push(denied);
        issues.push(locked.clone());
        issues.push(locked);

        assert_eq!(
            issues.counts_by_kind(),
            vec![
                (ScanIssueKind::SharingViolation, 2),
                (ScanIssueKind::AccessDenied, 1)
            ]
        );
        assert_eq!(issues.len(), 3);
    } // End of fn counts_are_sorted_most_frequent_first.

    #[test]
    fn every_kind_has_a_distinct_message_id() {
        let mut ids: Vec<&str> = ScanIssueKind::ALL
            .iter()
            .map(|kind| kind.message_id())
            .collect();

        ids.sort_unstable();
        ids.dedup();

        assert_eq!(ids.len(), ScanIssueKind::ALL.len());
    } // End of fn every_kind_has_a_distinct_message_id.
} // End of mod tests.
