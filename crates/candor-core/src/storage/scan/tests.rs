//! Scanner tests against the in-memory `FakeVolume`.

use std::path::Path;
use std::time::Duration;

use candor_os::{
    ChannelProgress, FileAttributes, FileId, NullProgress, OsErrorKind, ProgressStage, ReparseTag,
    VolumeInfo, VolumeSerial,
};
use candor_testkit::fakes::FakeVolume;
use candor_testkit::fakes::volume::{dir_entry, file_entry};

use super::*;
use crate::storage::aggregate::is_charged_elsewhere;

fn key(file: u128) -> FileKey {
    FileKey {
        volume: VolumeSerial(1),
        file: FileId(file),
    }
}

fn options(workers: usize) -> ScanOptions {
    ScanOptions {
        workers,
        queue_capacity: workers * 2,
    }
}

fn run(volume: &FakeVolume, workers: usize) -> ScanOutcome {
    let cancel = CancelToken::new();
    let control = RunControl::new(&cancel, &NullProgress);

    scan(volume, &[PathBuf::from("R:\\")], &options(workers), control).unwrap()
}

fn node_at(outcome: &ScanOutcome, path: &str) -> NodeId {
    outcome
        .tree
        .ids()
        .find(|id| outcome.tree.path(*id).as_deref() == Some(Path::new(path)))
        .unwrap()
}

fn sample_volume() -> FakeVolume {
    let mut volume = FakeVolume::new("R:\\");

    volume
        .add_file("R:\\a.txt", 10)
        .add_file("R:\\docs\\b.pdf", 100)
        .add_file("R:\\docs\\deep\\c.bin", 1_000)
        .add_dir("R:\\empty");
    volume
}

#[test]
fn scans_every_entry_and_sums_subtrees() {
    for workers in [1, 4] {
        let outcome = run(&sample_volume(), workers);
        let root = outcome.tree.roots()[0];
        let docs = node_at(&outcome, "R:\\docs");

        assert_eq!(outcome.status, ScanStatus::Completed);
        assert_eq!(outcome.tree.node(root).unwrap().logical_size(), 1_110);
        assert_eq!(outcome.tree.node(docs).unwrap().logical_size(), 1_100);
        assert_eq!(outcome.counters.files, 3);
        assert_eq!(outcome.counters.directories, 4);
        assert_eq!(outcome.counters.directories_listed, 4);
        assert_eq!(outcome.counters.entries, 7);
        assert!(outcome.issues.is_empty());
    }
}

#[test]
fn hard_links_are_charged_once() {
    let mut volume = FakeVolume::new("R:\\");
    let linked = EntryMetadata {
        file_key: Some(key(7)),
        link_count: Some(2),
        ..file_entry("x", 500)
    };

    volume
        .add_entry("R:\\one\\x.bin", linked.clone())
        .add_entry("R:\\two\\y.bin", linked)
        .add_entry(
            "R:\\plain.bin",
            EntryMetadata {
                file_key: Some(key(8)),
                ..file_entry("p", 5)
            },
        );

    let outcome = run(&volume, 3);
    let root = outcome.tree.roots()[0];
    let repeats: usize = outcome
        .tree
        .ids()
        .filter(|id| is_charged_elsewhere(outcome.tree.node(*id).unwrap()))
        .count();
    let plain = node_at(&outcome, "R:\\plain.bin");

    assert_eq!(outcome.tree.node(root).unwrap().logical_size(), 505);
    assert_eq!(repeats, 1);
    assert_eq!(outcome.counters.hard_link_repeats, 1);
    // A single-link file needs no side-table entry.
    assert_eq!(outcome.tree.file_key(plain), None);
}

#[test]
fn junctions_and_symlinks_are_recorded_not_followed() {
    let mut volume = FakeVolume::new("R:\\");
    let junction = EntryMetadata {
        attributes: FileAttributes(FileAttributes::DIRECTORY | FileAttributes::REPARSE_POINT),
        reparse_tag: Some(ReparseTag(ReparseTag::MOUNT_POINT)),
        ..dir_entry("j")
    };
    let symlink = EntryMetadata {
        attributes: FileAttributes(FileAttributes::REPARSE_POINT),
        reparse_tag: Some(ReparseTag(ReparseTag::SYMLINK)),
        ..file_entry("s", 0)
    };

    volume
        .add_entry("R:\\j", junction)
        .add_file("R:\\j\\behind.bin", 9_999)
        .add_entry("R:\\s", symlink);

    let outcome = run(&volume, 2);
    let junction_node = node_at(&outcome, "R:\\j");

    assert_eq!(volume.listings(), 1);
    assert_eq!(outcome.tree.children(junction_node).count(), 0);
    assert_eq!(outcome.counters.links, 2);
    assert_eq!(
        outcome
            .tree
            .node(outcome.tree.roots()[0])
            .unwrap()
            .logical_size(),
        0
    );
}

#[test]
fn unreadable_folders_and_entries_become_issues_and_mark_totals_incomplete() {
    let mut volume = sample_volume();

    volume
        .add_dir("R:\\denied")
        .fail_folder("R:\\denied", OsErrorKind::AccessDenied)
        .fail_entry("R:\\docs", "locked.bin", OsErrorKind::SharingViolation);

    let outcome = run(&volume, 2);
    let root = outcome.tree.roots()[0];
    let denied = node_at(&outcome, "R:\\denied");
    let kinds: Vec<(ScanIssueKind, u64)> = outcome.issues.counts_by_kind();
    let root_flags: NodeFlags = outcome.tree.node(root).unwrap().flags();
    let denied_flags: NodeFlags = outcome.tree.node(denied).unwrap().flags();
    let paths: Vec<&Path> = outcome.issues.iter().map(ScanIssue::path).collect();

    assert_eq!(outcome.status, ScanStatus::Completed);
    assert_eq!(kinds.len(), 2);
    assert!(paths.contains(&Path::new("R:\\docs\\locked.bin")));
    assert!(paths.contains(&Path::new("R:\\denied")));
    assert!(denied_flags.contains(NodeFlags::HAS_ISSUE));
    assert!(root_flags.contains(NodeFlags::SIZE_INCOMPLETE));
    assert_eq!(outcome.tree.node(root).unwrap().logical_size(), 1_110);
}

#[test]
fn cloud_only_folders_are_not_listed() {
    let mut volume = FakeVolume::new("R:\\");
    let placeholder_folder = EntryMetadata {
        attributes: FileAttributes(
            FileAttributes::DIRECTORY | FileAttributes::RECALL_ON_DATA_ACCESS,
        ),
        ..dir_entry("cloud")
    };
    let synced_folder = EntryMetadata {
        reparse_tag: Some(ReparseTag(ReparseTag::CLOUD)),
        attributes: FileAttributes(FileAttributes::DIRECTORY | FileAttributes::REPARSE_POINT),
        ..dir_entry("synced")
    };

    volume
        .add_entry("R:\\cloud", placeholder_folder)
        .add_file("R:\\cloud\\remote.docx", 50)
        .add_entry("R:\\synced", synced_folder)
        .add_file("R:\\synced\\local.docx", 7);

    let outcome = run(&volume, 2);
    let kinds: Vec<ScanIssueKind> = outcome.issues.iter().map(ScanIssue::kind).collect();
    let root = outcome.tree.roots()[0];

    assert_eq!(kinds, vec![ScanIssueKind::CloudNotExpanded]);
    assert_eq!(volume.listings(), 2);
    assert_eq!(outcome.tree.node(root).unwrap().logical_size(), 7);
    assert_eq!(outcome.counters.cloud_placeholders, 2);
}

#[test]
fn a_cancelled_scan_returns_a_flagged_subset() {
    let cancel = CancelToken::new();

    cancel.cancel();

    let control = RunControl::new(&cancel, &NullProgress);
    let outcome = scan(
        &sample_volume(),
        &[PathBuf::from("R:\\")],
        &options(2),
        control,
    )
    .unwrap();
    let root = outcome.tree.roots()[0];

    assert_eq!(outcome.status, ScanStatus::Cancelled);
    assert_eq!(outcome.tree.len(), 1);
    assert!(
        outcome
            .tree
            .node(root)
            .unwrap()
            .flags()
            .contains(NodeFlags::SIZE_INCOMPLETE)
    );
}

#[test]
fn invalid_options_are_refused() {
    let cancel = CancelToken::new();
    let control = RunControl::new(&cancel, &NullProgress);
    let roots = [PathBuf::from("R:\\")];
    let no_workers = ScanOptions {
        workers: 0,
        queue_capacity: 4,
    };
    let small_queue = ScanOptions {
        workers: 4,
        queue_capacity: 2,
    };

    assert!(matches!(
        scan(&sample_volume(), &roots, &no_workers, control),
        Err(CoreError::InvalidConfig {
            field: "scan.workers",
            ..
        })
    ));
    assert!(matches!(
        scan(&sample_volume(), &roots, &small_queue, control),
        Err(CoreError::InvalidConfig { .. })
    ));
    assert!(ScanOptions::default().validate().is_ok());
}

#[test]
fn missing_and_link_roots_are_issues() {
    let mut volume = FakeVolume::new("R:\\");
    let junction = EntryMetadata {
        attributes: FileAttributes(FileAttributes::DIRECTORY | FileAttributes::REPARSE_POINT),
        reparse_tag: Some(ReparseTag(ReparseTag::MOUNT_POINT)),
        ..dir_entry("j")
    };

    volume.add_entry("R:\\j", junction);

    let cancel = CancelToken::new();
    let control = RunControl::new(&cancel, &NullProgress);
    let roots = [PathBuf::from("R:\\missing"), PathBuf::from("R:\\j")];
    let outcome = scan(&volume, &roots, &options(1), control).unwrap();
    let kinds: Vec<ScanIssueKind> = outcome.issues.iter().map(ScanIssue::kind).collect();

    assert_eq!(
        kinds,
        vec![ScanIssueKind::NotFound, ScanIssueKind::ReparseNotFollowed]
    );
    assert_eq!(outcome.tree.len(), 1);
    assert_eq!(volume.listings(), 0);
}

#[test]
fn a_directory_key_seen_twice_is_entered_once() {
    let mut volume = FakeVolume::new("R:\\");
    let same_dir = EntryMetadata {
        file_key: Some(key(42)),
        ..dir_entry("d")
    };

    volume
        .add_entry("R:\\a", same_dir.clone())
        .add_entry("R:\\b", same_dir)
        .add_file("R:\\a\\f", 3)
        .add_file("R:\\b\\f", 3);

    let outcome = run(&volume, 1);
    let kinds: Vec<ScanIssueKind> = outcome.issues.iter().map(ScanIssue::kind).collect();

    assert_eq!(kinds, vec![ScanIssueKind::ReparseNotFollowed]);
    assert_eq!(volume.listings(), 2);
    assert_eq!(
        outcome
            .tree
            .node(outcome.tree.roots()[0])
            .unwrap()
            .logical_size(),
        3
    );
}

/// A source whose listing panics, standing in for a bug in an implementation.
struct PanickingSource;

impl VolumeSource for PanickingSource {
    fn volumes(&self) -> Result<Vec<VolumeInfo>, OsError> {
        Ok(Vec::new())
    }

    fn metadata(&self, _path: &Path) -> Result<EntryMetadata, OsError> {
        Ok(dir_entry("R:\\"))
    }

    fn read_dir(&self, _directory: &Path, _cancel: &CancelToken) -> Result<DirListing, OsError> {
        panic!("simulated bug in a volume source");
    }
}

#[test]
fn a_panicking_source_is_reported_as_a_worker_failure() {
    let cancel = CancelToken::new();
    let control = RunControl::new(&cancel, &NullProgress);
    let result = scan(
        &PanickingSource,
        &[PathBuf::from("R:\\")],
        &options(2),
        control,
    );

    assert!(matches!(result, Err(CoreError::WorkerFailed { .. })));
}

#[test]
fn progress_ends_with_a_finished_event() {
    let cancel = CancelToken::new();
    let (sink, receiver) = ChannelProgress::new(64, Duration::ZERO);
    let control = RunControl::new(&cancel, &sink);

    scan(
        &sample_volume(),
        &[PathBuf::from("R:\\")],
        &options(2),
        control,
    )
    .unwrap();

    let events: Vec<ProgressStage> = receiver.try_iter().map(|event| event.stage).collect();

    assert_eq!(events.first(), Some(&ProgressStage::Scanning));
    assert_eq!(events.last(), Some(&ProgressStage::Finished));
}
