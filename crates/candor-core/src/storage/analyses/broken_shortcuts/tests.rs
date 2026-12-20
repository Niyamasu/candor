//! Shortcut checks over the fuzz seed corpus (real MS-SHLLINK bytes), `FakeContent` and
//! `FakeProbe`.

use std::ffi::OsStr;

use candor_os::{CancelToken, FileAttributes, NullProgress, OsErrorKind};
use candor_testkit::fakes::{FakeContent, FakeProbe};

use super::*;
use crate::storage::tree::NodeData;

/// Target `D:\data\report.txt` (local, Unicode).
const LOCAL_UNICODE: &[u8] = include_bytes!("../../../../../../fuzz/corpus/lnk/local_unicode.lnk");
/// Target `D:\data\missing.bin` (local, ANSI).
const LOCAL_ANSI: &[u8] = include_bytes!("../../../../../../fuzz/corpus/lnk/local_ansi.lnk");
/// Target `\\server\share\docs\plan.docx`.
const NETWORK: &[u8] = include_bytes!("../../../../../../fuzz/corpus/lnk/network.lnk");
/// Target `..\sibling\file.txt`, relative to the shortcut.
const RELATIVE: &[u8] = include_bytes!("../../../../../../fuzz/corpus/lnk/relative_only.lnk");
/// A shell item only, no path.
const ID_LIST_ONLY: &[u8] = include_bytes!("../../../../../../fuzz/corpus/lnk/id_list_only.lnk");

fn data(attributes: u32, kind: EntryKind) -> NodeData {
    NodeData {
        kind,
        logical_size: 100,
        allocated_size: 100,
        attributes: FileAttributes(attributes),
        modified: None,
        accessed: None,
        link_count: 1,
    }
}

/// Shortcuts under `R:\links\` with their content in the fake reader.
struct Fixture {
    tree: ScanTree,
    folder: NodeId,
    content: FakeContent,
    probe: FakeProbe,
} // End of struct Fixture.

impl Fixture {
    fn new() -> Self {
        let mut tree = ScanTree::new();
        let folder_data = data(FileAttributes::DIRECTORY, EntryKind::Directory);
        let root = tree.add_root(OsStr::new("R:\\"), &folder_data).unwrap();
        let folder = tree
            .add_child(root, OsStr::new("links"), &folder_data)
            .unwrap();

        Self {
            tree,
            folder,
            content: FakeContent::new(),
            probe: FakeProbe::new(),
        }
    }

    fn add(&mut self, name: &str, bytes: &[u8]) -> NodeId {
        let id = self
            .tree
            .add_child(self.folder, OsStr::new(name), &data(0, EntryKind::File))
            .unwrap();

        self.content
            .add(format!("R:\\links\\{name}"), bytes.to_vec());
        id
    }

    fn run(&self) -> ShortcutReport {
        let cancel = CancelToken::new();
        let sources = ShortcutSources {
            reader: &self.content,
            probe: &self.probe,
        };

        check_shortcuts(&self.tree, sources, RunControl::new(&cancel, &NullProgress)).unwrap()
    }

    fn state_of(report: &ShortcutReport, node: NodeId) -> ShortcutState {
        report
            .shortcuts
            .iter()
            .find(|finding| finding.node == node)
            .map(|finding| finding.state.clone())
            .unwrap()
    }
}

#[test]
fn every_class_of_shortcut_is_told_apart() {
    let mut fixture = Fixture::new();
    let valid = fixture.add("valid.lnk", LOCAL_UNICODE);
    let broken = fixture.add("broken.LNK", LOCAL_ANSI);
    let network = fixture.add("net.lnk", NETWORK);
    let relative = fixture.add("rel.lnk", RELATIVE);
    let shell = fixture.add("shell.lnk", ID_LIST_ONLY);
    let junk = fixture.add("junk.lnk", b"not a shortcut");
    let unreadable = fixture
        .tree
        .add_child(
            fixture.folder,
            OsStr::new("lost.lnk"),
            &data(0, EntryKind::File),
        )
        .unwrap();

    fixture.add("readme.txt", b"plain text");
    fixture
        .probe
        .set(
            "D:\\data\\report.txt",
            PathState::Present(FileAttributes(0)),
        )
        .set(
            "R:\\sibling\\file.txt",
            PathState::Present(FileAttributes(0)),
        )
        // Probing the share would fail; the check must not probe network targets at all.
        .fail("\\\\server\\share\\docs\\plan.docx", OsErrorKind::Other);

    let report = fixture.run();
    let broken_nodes: Vec<NodeId> = report.broken().map(|finding| finding.node).collect();

    assert_eq!(report.shortcuts.len(), 7);
    assert_eq!(Fixture::state_of(&report, valid), ShortcutState::Valid);
    assert_eq!(Fixture::state_of(&report, broken), ShortcutState::Broken);
    assert_eq!(
        Fixture::state_of(&report, network),
        ShortcutState::NotFixedLocal(MediaKind::Network)
    );
    assert_eq!(Fixture::state_of(&report, relative), ShortcutState::Valid);
    assert_eq!(Fixture::state_of(&report, shell), ShortcutState::NoTarget);
    assert!(matches!(
        Fixture::state_of(&report, junk),
        ShortcutState::Unparseable(_)
    ));
    assert_eq!(
        Fixture::state_of(&report, unreadable),
        ShortcutState::Unreadable
    );
    assert_eq!(broken_nodes, vec![broken]);
    assert_eq!(report.issues.len(), 1);
    assert_eq!(
        report.shortcuts[3].target.as_deref(),
        Some(Path::new("R:\\sibling\\file.txt"))
    );
}

#[test]
fn cloud_only_shortcuts_are_never_opened() {
    let mut fixture = Fixture::new();
    let cloud = fixture
        .tree
        .add_child(
            fixture.folder,
            OsStr::new("cloud.lnk"),
            &data(FileAttributes::RECALL_ON_OPEN, EntryKind::CloudPlaceholder),
        )
        .unwrap();

    fixture.content.add_cloud_only("R:\\links\\cloud.lnk");

    let report = fixture.run();

    assert_eq!(Fixture::state_of(&report, cloud), ShortcutState::CloudOnly);
    assert!(fixture.content.refused_cloud().is_empty());
    assert!(fixture.content.opened().is_empty());
}

#[test]
fn undecidable_targets_are_never_called_broken() {
    let mut fixture = Fixture::new();
    let unmounted = fixture.add("a.lnk", LOCAL_UNICODE);
    let denied = fixture.add("b.lnk", LOCAL_ANSI);
    let mut inexact_bytes: Vec<u8> = LOCAL_ANSI.to_vec();
    let path_start: usize = inexact_bytes
        .windows(8)
        .position(|window| window == b"D:\\data\\")
        .unwrap();

    // Make the ANSI path non-ASCII: its code page is unknown, so the path is inexact.
    inexact_bytes[path_start + 3] = 0xE9;

    let inexact = fixture.add("c.lnk", &inexact_bytes);

    fixture
        .probe
        .set("D:\\data\\report.txt", PathState::VolumeNotMounted)
        .fail("D:\\data\\missing.bin", OsErrorKind::AccessDenied);

    let report = fixture.run();

    assert_eq!(
        Fixture::state_of(&report, unmounted),
        ShortcutState::VolumeNotMounted
    );
    assert_eq!(
        Fixture::state_of(&report, denied),
        ShortcutState::Undetermined
    );
    assert_eq!(
        Fixture::state_of(&report, inexact),
        ShortcutState::InexactTarget
    );
    assert_eq!(report.broken().count(), 0);
    assert_eq!(report.issues.len(), 1);
}

#[test]
fn lexical_normalization_handles_dots() {
    let normalized = normalize_lexically(Path::new("R:\\a\\.\\b\\..\\c.txt"));

    assert_eq!(normalized, PathBuf::from("R:\\a\\c.txt"));
}

#[test]
fn every_state_has_a_message_id() {
    let states = [
        ShortcutState::Valid,
        ShortcutState::Broken,
        ShortcutState::NoTarget,
        ShortcutState::InexactTarget,
        ShortcutState::VolumeNotMounted,
        ShortcutState::NotFixedLocal(MediaKind::Removable),
        ShortcutState::Undetermined,
        ShortcutState::Unparseable(LnkError::Unterminated { structure: "x" }),
        ShortcutState::Unreadable,
        ShortcutState::CloudOnly,
    ];
    let mut ids: Vec<&str> = states.iter().map(ShortcutState::message_id).collect();

    ids.sort_unstable();
    ids.dedup();

    assert_eq!(ids.len(), states.len());
}

#[test]
fn a_cancelled_check_stops_before_reading() {
    let mut fixture = Fixture::new();

    fixture.add("a.lnk", LOCAL_UNICODE);

    let cancel = CancelToken::new();

    cancel.cancel();

    let sources = ShortcutSources {
        reader: &fixture.content,
        probe: &fixture.probe,
    };
    let report = check_shortcuts(
        &fixture.tree,
        sources,
        RunControl::new(&cancel, &NullProgress),
    )
    .unwrap();

    assert!(report.cancelled);
    assert!(report.shortcuts.is_empty());
    assert!(fixture.content.opened().is_empty());
}
