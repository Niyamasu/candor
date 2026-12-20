//! Duplicate search tests over a hand-built tree and the in-memory `FakeContent`.

use std::ffi::OsStr;

use candor_os::{CancelToken, FileAttributes, FileId, NullProgress, OsErrorKind, VolumeSerial};
use candor_testkit::fakes::FakeContent;

use super::*;
use crate::storage::tree::{NodeData, NodeFlags};

fn file_data(size: u64, attributes: u32) -> NodeData {
    NodeData {
        kind: EntryKind::File,
        logical_size: size,
        allocated_size: size,
        attributes: FileAttributes(attributes),
        modified: None,
        accessed: None,
        link_count: 1,
    }
}

/// A tree under `R:\` and the content of its files.
struct Fixture {
    tree: ScanTree,
    root: NodeId,
    content: FakeContent,
} // End of struct Fixture.

impl Fixture {
    fn new() -> Self {
        let mut tree = ScanTree::new();
        let folder = NodeData {
            kind: EntryKind::Directory,
            ..file_data(0, FileAttributes::DIRECTORY)
        };
        let root = tree.add_root(OsStr::new("R:\\"), &folder).unwrap();

        Self {
            tree,
            root,
            content: FakeContent::new(),
        }
    }

    fn add(&mut self, name: &str, bytes: &[u8]) -> NodeId {
        let size = u64::try_from(bytes.len()).unwrap();
        let id = self
            .tree
            .add_child(self.root, OsStr::new(name), &file_data(size, 0))
            .unwrap();

        self.content.add(format!("R:\\{name}"), bytes.to_vec());
        id
    }

    fn run(&self, options: &DuplicateOptions) -> DuplicateReport {
        let cancel = CancelToken::new();

        find_duplicates(
            &self.tree,
            &self.content,
            options,
            RunControl::new(&cancel, &NullProgress),
        )
        .unwrap()
    }
}

fn small_blocks(min_size: u64) -> DuplicateOptions {
    DuplicateOptions {
        min_size,
        block_size: 4,
    }
}

#[test]
fn same_ends_but_different_middles_are_not_duplicates() {
    let mut fixture = Fixture::new();
    let a = fixture.add("a", b"HEADxxxxxxxxxxxxTAIL");
    let b = fixture.add("b", b"HEADxxxxxxxxxxxxTAIL");

    fixture.add("c", b"HEADxxxxxxyxxxxxTAIL");
    fixture.add("d", b"HEADxxxxTAIL");

    let report = fixture.run(&small_blocks(1));

    assert_eq!(report.groups.len(), 1);
    assert_eq!(report.groups[0].files, vec![a, b]);
    assert_eq!(report.groups[0].size, 20);
    assert_eq!(report.groups[0].redundant_bytes(), 20);
    assert_eq!(report.status, DuplicateStatus::Completed);
    assert!(report.issues.is_empty());
}

#[test]
fn files_within_two_blocks_are_hashed_once() {
    let mut fixture = Fixture::new();

    fixture.add("a", b"12345678");
    fixture.add("b", b"12345678");
    fixture.add("c", b"12345679");

    let report = fixture.run(&small_blocks(1));

    assert_eq!(report.groups.len(), 1);
    assert_eq!(fixture.content.opened().len(), 3);
    assert_eq!(report.bytes_read, 24);
}

#[test]
fn hard_links_of_one_file_are_not_duplicates() {
    let mut fixture = Fixture::new();
    let a = fixture.add("a", b"same bytes");
    let b = fixture.add("b", b"same bytes");
    let key = FileKey {
        volume: VolumeSerial(1),
        file: FileId(9),
    };

    fixture.tree.set_file_key(a, key).unwrap();
    fixture.tree.set_file_key(b, key).unwrap();

    let report = fixture.run(&small_blocks(1));

    assert!(report.groups.is_empty());
    assert!(fixture.content.opened().is_empty());
}

#[test]
fn charged_elsewhere_names_are_skipped() {
    let mut fixture = Fixture::new();

    fixture.add("a", b"same bytes");

    let b = fixture.add("b", b"same bytes");

    fixture
        .tree
        .node_mut(b)
        .unwrap()
        .insert_flags(NodeFlags::CHARGED_ELSEWHERE);

    assert!(fixture.run(&small_blocks(1)).groups.is_empty());
}

#[test]
fn cloud_only_files_are_never_opened() {
    let mut fixture = Fixture::new();

    fixture.add("a", b"0123456789");
    fixture.add("b", b"0123456789");

    let cloud = fixture
        .tree
        .add_child(
            fixture.root,
            OsStr::new("cloud"),
            &file_data(10, FileAttributes::RECALL_ON_DATA_ACCESS),
        )
        .unwrap();

    fixture.content.add_cloud_only("R:\\cloud");

    let report = fixture.run(&small_blocks(1));

    assert_eq!(report.skipped_cloud, 1);
    assert!(fixture.content.refused_cloud().is_empty());
    assert!(!report.groups[0].files.contains(&cloud));
}

#[test]
fn default_minimum_ignores_small_files_and_counts_empty_ones() {
    let mut fixture = Fixture::new();

    fixture.add("a", b"tiny");
    fixture.add("b", b"tiny");
    fixture.add("e1", b"");
    fixture.add("e2", b"");

    let report = fixture.run(&DuplicateOptions::default());

    assert!(report.groups.is_empty());
    assert_eq!(report.empty_files, 2);
    assert!(fixture.content.opened().is_empty());
}

#[test]
fn unreadable_and_changed_files_become_issues() {
    let mut fixture = Fixture::new();

    fixture.add("a", b"abcdefghijkl");
    fixture.add("b", b"abcdefghijkl");

    // In the tree with 12 bytes, but the reader has none for it.
    fixture
        .tree
        .add_child(fixture.root, OsStr::new("gone"), &file_data(12, 0))
        .unwrap();
    // In the tree with 12 bytes, but it now holds 3.
    fixture
        .tree
        .add_child(fixture.root, OsStr::new("shrunk"), &file_data(12, 0))
        .unwrap();
    fixture.content.add("R:\\shrunk", b"abc".to_vec());

    let report = fixture.run(&small_blocks(1));
    let kinds: Vec<ScanIssueKind> = report.issues.iter().map(ScanIssue::kind).collect();

    assert_eq!(report.groups.len(), 1);
    assert_eq!(report.groups[0].files.len(), 2);
    assert!(kinds.contains(&ScanIssueKind::NotFound));
    assert!(kinds.contains(&ScanIssueKind::ChangedSinceScan));
    assert_eq!(
        ScanIssueKind::from_os(OsErrorKind::NotFound),
        ScanIssueKind::NotFound
    );
}

#[test]
fn invalid_options_are_refused() {
    let fixture = Fixture::new();
    let cancel = CancelToken::new();
    let control = RunControl::new(&cancel, &NullProgress);
    let zero_min = DuplicateOptions {
        min_size: 0,
        block_size: 4,
    };
    let zero_block = DuplicateOptions {
        min_size: 1,
        block_size: 0,
    };

    for options in [zero_min, zero_block] {
        let result = find_duplicates(&fixture.tree, &fixture.content, &options, control);

        assert!(matches!(result, Err(CoreError::InvalidConfig { .. })));
    }
}

#[test]
fn a_cancelled_search_reads_nothing() {
    let mut fixture = Fixture::new();

    fixture.add("a", b"0123456789");
    fixture.add("b", b"0123456789");

    let cancel = CancelToken::new();

    cancel.cancel();

    let report = find_duplicates(
        &fixture.tree,
        &fixture.content,
        &small_blocks(1),
        RunControl::new(&cancel, &NullProgress),
    )
    .unwrap();

    assert_eq!(report.status, DuplicateStatus::Cancelled);
    assert!(report.groups.is_empty());
    assert!(fixture.content.opened().is_empty());
}

#[test]
fn groups_are_ordered_by_redundant_bytes() {
    let mut fixture = Fixture::new();

    fixture.add("s1", b"small");
    fixture.add("s2", b"small");
    fixture.add("s3", b"small");
    fixture.add("b1", b"bigger content");
    fixture.add("b2", b"bigger content");

    let report = fixture.run(&small_blocks(1));
    let sizes: Vec<u64> = report.groups.iter().map(|group| group.size).collect();

    assert_eq!(sizes, vec![14, 5]);
}
