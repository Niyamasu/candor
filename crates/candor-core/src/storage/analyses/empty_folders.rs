//! Empty folders (A5): a folder is empty when it was listed and holds nothing or only empty
//! folders; any issue under it makes the answer Unknown.
//!
//! States combine bottom-up in one reverse pass: any content that is not an empty folder makes
//! a folder `NotEmpty` (proof wins), otherwise an issue on it or an `Unknown` child makes it
//! `Unknown`, otherwise it is `Empty`. Links, junctions and cloud placeholder files count as
//! content.

use crate::storage::aggregate::{is_folder, is_incomplete};
use crate::storage::tree::{Node, NodeId, ScanTree};

/// What is known about a folder's emptiness.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EmptyState {
    /// Listed, and holds nothing or only empty folders.
    Empty,
    /// Holds at least one entry that is not an empty folder.
    NotEmpty,
    /// Something under it could not be read or was not listed.
    Unknown,
} // End of enum EmptyState.

impl EmptyState {
    /// Combines a folder's state so far with one child's contribution.
    #[must_use]
    fn combine(self, child: Self) -> Self {
        match (self, child) {
            (Self::NotEmpty, _) | (_, Self::NotEmpty) => Self::NotEmpty,
            (Self::Unknown, _) | (_, Self::Unknown) => Self::Unknown,
            (Self::Empty, Self::Empty) => Self::Empty,
        } // End of match pair.
    } // End of fn combine.
} // End of impl EmptyState.

/// The empty folders of a tree.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EmptyFoldersReport {
    /// The highest empty folders: each is empty and its parent is not (or is a scan root);
    /// folders inside them are not listed again. Scan roots are never listed.
    pub topmost: Vec<NodeId>,
    /// All empty folders, nested ones included.
    pub empty_count: u64,
    /// Folders whose state is unknown because of an issue under them.
    pub unknown_count: u64,
} // End of struct EmptyFoldersReport.

/// Classifies every folder; non-folders get `None`. Indexed by `NodeId::index`.
#[must_use]
pub fn folder_states(tree: &ScanTree) -> Vec<Option<EmptyState>> {
    let mut states: Vec<Option<EmptyState>> = tree
        .ids()
        .map(|id| tree.node(id).and_then(initial_state))
        .collect();

    for id in tree.ids().rev() {
        propagate(tree, &mut states, id);
    } // End of for id.

    states
} // End of fn folder_states.

/// A folder starts Empty, or Unknown when it has its own issue or something below it does.
fn initial_state(node: &Node) -> Option<EmptyState> {
    let is_container = is_folder(node);
    let has_issue = is_incomplete(node);

    if !is_container {
        return None;
    } // End of if not is_container.

    let state: EmptyState = if has_issue {
        EmptyState::Unknown
    } else {
        EmptyState::Empty
    }; // End of if has_issue.

    Some(state)
} // End of fn initial_state.

/// Merges a finished node's contribution into its parent's state.
fn propagate(tree: &ScanTree, states: &mut [Option<EmptyState>], id: NodeId) {
    let Some(parent) = tree.node(id).and_then(Node::parent) else {
        return;
    }; // End of let-else parent.
    // A child that is not a folder is content; a folder contributes its own final state.
    let contribution: EmptyState = states
        .get(id.index())
        .copied()
        .flatten()
        .unwrap_or(EmptyState::NotEmpty);

    if let Some(Some(parent_state)) = states.get_mut(parent.index()) {
        *parent_state = parent_state.combine(contribution);
    } // End of if let parent_state.
} // End of fn propagate.

/// Finds the empty folders, reporting only the highest of each nested group.
#[must_use]
pub fn empty_folders(tree: &ScanTree) -> EmptyFoldersReport {
    let states: Vec<Option<EmptyState>> = folder_states(tree);
    let mut report = EmptyFoldersReport::default();

    for id in tree.ids() {
        let state: Option<EmptyState> = states.get(id.index()).copied().flatten();

        match state {
            Some(EmptyState::Empty) => add_empty(tree, &states, &mut report, id),
            Some(EmptyState::Unknown) => {
                report.unknown_count = report.unknown_count.saturating_add(1);
            }
            Some(EmptyState::NotEmpty) | None => {}
        } // End of match state.
    } // End of for id.

    report
} // End of fn empty_folders.

/// Counts an empty folder and lists it when its parent is not empty or is a root.
fn add_empty(
    tree: &ScanTree,
    states: &[Option<EmptyState>],
    report: &mut EmptyFoldersReport,
    id: NodeId,
) {
    let Some(parent) = tree.node(id).and_then(Node::parent) else {
        return;
    }; // End of let-else parent: roots are never listed.
    let parent_state: Option<EmptyState> = states.get(parent.index()).copied().flatten();
    let is_parent_root = tree
        .node(parent)
        .is_some_and(|node| node.parent().is_none());
    let is_topmost = parent_state != Some(EmptyState::Empty) || is_parent_root;

    report.empty_count = report.empty_count.saturating_add(1);

    if is_topmost {
        report.topmost.push(id);
    } // End of if is_topmost.
} // End of fn add_empty.

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::tree::{NodeData, NodeFlags};
    use candor_os::{EntryKind, FileAttributes};
    use std::ffi::OsStr;

    fn folder() -> NodeData {
        NodeData {
            kind: EntryKind::Directory,
            logical_size: 0,
            allocated_size: 0,
            attributes: FileAttributes(FileAttributes::DIRECTORY),
            modified: None,
            accessed: None,
            link_count: 1,
        }
    }

    fn entry(kind: EntryKind) -> NodeData {
        NodeData {
            kind,
            attributes: FileAttributes::default(),
            ..folder()
        }
    }

    #[test]
    fn nested_empty_folders_report_the_highest_only() {
        let mut tree = ScanTree::new();
        let root = tree.add_root(OsStr::new("R:\\"), &folder()).unwrap();
        let outer = tree
            .add_child(root, OsStr::new("outer"), &folder())
            .unwrap();
        let inner = tree
            .add_child(outer, OsStr::new("inner"), &folder())
            .unwrap();
        let full = tree.add_child(root, OsStr::new("full"), &folder()).unwrap();
        let lone = tree.add_child(full, OsStr::new("lone"), &folder()).unwrap();

        tree.add_child(full, OsStr::new("x.txt"), &entry(EntryKind::File))
            .unwrap();

        let report = empty_folders(&tree);
        let states = folder_states(&tree);

        assert_eq!(report.topmost, vec![outer, lone]);
        assert_eq!(report.empty_count, 3);
        assert_eq!(states[inner.index()], Some(EmptyState::Empty));
        assert_eq!(states[full.index()], Some(EmptyState::NotEmpty));
        assert_eq!(states[root.index()], Some(EmptyState::NotEmpty));
    }

    #[test]
    fn issues_make_the_state_unknown_unless_content_proves_otherwise() {
        let mut tree = ScanTree::new();
        let root = tree.add_root(OsStr::new("R:\\"), &folder()).unwrap();
        let denied = tree
            .add_child(root, OsStr::new("denied"), &folder())
            .unwrap();
        let parent = tree
            .add_child(root, OsStr::new("parent"), &folder())
            .unwrap();
        let mixed = tree
            .add_child(root, OsStr::new("mixed"), &folder())
            .unwrap();
        let mixed_denied = tree.add_child(mixed, OsStr::new("d"), &folder()).unwrap();

        tree.add_child(parent, OsStr::new("child"), &folder())
            .unwrap();
        tree.add_child(mixed, OsStr::new("f"), &entry(EntryKind::File))
            .unwrap();

        for id in [denied, mixed_denied] {
            tree.node_mut(id)
                .unwrap()
                .insert_flags(NodeFlags::HAS_ISSUE);
        }

        let child_of_parent = tree.children(parent).next().unwrap();

        tree.node_mut(child_of_parent)
            .unwrap()
            .insert_flags(NodeFlags::SIZE_INCOMPLETE);

        let states = folder_states(&tree);
        let report = empty_folders(&tree);

        assert_eq!(states[denied.index()], Some(EmptyState::Unknown));
        assert_eq!(states[parent.index()], Some(EmptyState::Unknown));
        assert_eq!(states[mixed.index()], Some(EmptyState::NotEmpty));
        assert!(report.topmost.is_empty());
        assert_eq!(report.unknown_count, 4);
    }

    #[test]
    fn links_count_as_content() {
        let mut tree = ScanTree::new();
        let root = tree.add_root(OsStr::new("R:\\"), &folder()).unwrap();
        let holder = tree.add_child(root, OsStr::new("h"), &folder()).unwrap();
        let junction = NodeData {
            attributes: FileAttributes(FileAttributes::DIRECTORY | FileAttributes::REPARSE_POINT),
            ..entry(EntryKind::Junction)
        };

        tree.add_child(holder, OsStr::new("j"), &junction).unwrap();

        assert_eq!(
            folder_states(&tree)[holder.index()],
            Some(EmptyState::NotEmpty)
        );
        assert!(empty_folders(&tree).topmost.is_empty());
    }
} // End of mod tests.
