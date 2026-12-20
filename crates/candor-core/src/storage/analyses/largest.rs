//! Largest files and folders (A2): a top-K selection by size, logical and allocated.
//!
//! A bounded min-heap keeps the K largest seen so far, so the work is O(N log K) and the
//! memory O(K) whatever the tree size. Extra hard-link names are skipped (their bytes are
//! charged to the first name); scan roots are not listed as folders.

use std::cmp::Reverse;
use std::collections::BinaryHeap;

use crate::storage::aggregate::{
    SizeBasis, charged_bytes, is_charged_elsewhere, is_file, is_folder, is_incomplete,
};
use crate::storage::tree::{Node, NodeId, ScanTree};

/// One entry of a largest-items list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RankedNode {
    /// The node.
    pub node: NodeId,
    /// Its size on the requested basis.
    pub bytes: u64,
    /// True when the size is "at least" (something below could not be read).
    pub incomplete: bool,
} // End of struct RankedNode.

/// The `limit` largest files on `basis`, largest first (ties: earlier node first).
#[must_use]
pub fn largest_files(tree: &ScanTree, limit: usize, basis: SizeBasis) -> Vec<RankedNode> {
    top_k(tree, limit, basis, is_ranked_file)
} // End of fn largest_files.

/// The `limit` largest folders below the scan roots on `basis`, largest first.
#[must_use]
pub fn largest_folders(tree: &ScanTree, limit: usize, basis: SizeBasis) -> Vec<RankedNode> {
    top_k(tree, limit, basis, is_ranked_folder)
} // End of fn largest_folders.

/// A file that is charged here.
fn is_ranked_file(node: &Node) -> bool {
    is_file(node) && !is_charged_elsewhere(node)
} // End of fn is_ranked_file.

/// A folder that is not a scan root.
fn is_ranked_folder(node: &Node) -> bool {
    is_folder(node) && node.parent().is_some()
} // End of fn is_ranked_folder.

/// The heap key: more bytes ranks higher; on equal bytes the earlier node ranks higher.
type RankKey = (u64, Reverse<NodeId>);

/// Selects the `limit` highest-ranked nodes accepted by `accepts`.
fn top_k(
    tree: &ScanTree,
    limit: usize,
    basis: SizeBasis,
    accepts: fn(&Node) -> bool,
) -> Vec<RankedNode> {
    let mut heap: BinaryHeap<Reverse<RankKey>> = BinaryHeap::with_capacity(limit);

    for id in tree.ids() {
        let Some(node) = tree.node(id) else {
            continue;
        }; // End of let-else node.

        let is_accepted = accepts(node);

        if is_accepted {
            let key: RankKey = (charged_bytes(node, basis), Reverse(id));

            offer(&mut heap, limit, key);
        } // End of if is_accepted.
    } // End of for id.

    heap.into_sorted_vec()
        .into_iter()
        .map(|Reverse((bytes, Reverse(node)))| ranked(tree, node, bytes))
        .collect()
} // End of fn top_k.

/// Keeps `key` when the heap has room or it outranks the lowest kept key.
fn offer(heap: &mut BinaryHeap<Reverse<RankKey>>, limit: usize, key: RankKey) {
    let has_room = heap.len() < limit;
    let outranks_lowest = heap.peek().is_some_and(|Reverse(lowest)| key > *lowest);

    if has_room {
        heap.push(Reverse(key));
    } else if outranks_lowest {
        heap.pop();
        heap.push(Reverse(key));
    } // End of if has_room.
} // End of fn offer.

/// Builds one result entry.
fn ranked(tree: &ScanTree, node: NodeId, bytes: u64) -> RankedNode {
    let incomplete: bool = tree.node(node).is_some_and(is_incomplete);

    RankedNode {
        node,
        bytes,
        incomplete,
    }
} // End of fn ranked.

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::aggregate::compute_subtree_totals;
    use crate::storage::tree::NodeData;
    use candor_os::{EntryKind, FileAttributes};
    use std::ffi::OsStr;

    fn file(size: u64, allocated: u64) -> NodeData {
        NodeData {
            kind: EntryKind::File,
            logical_size: size,
            allocated_size: allocated,
            attributes: FileAttributes::default(),
            modified: None,
            accessed: None,
            link_count: 1,
        }
    }

    fn folder() -> NodeData {
        NodeData {
            kind: EntryKind::Directory,
            attributes: FileAttributes(FileAttributes::DIRECTORY),
            ..file(0, 0)
        }
    }

    #[test]
    fn keeps_the_k_largest_in_order_with_stable_ties() {
        let mut tree = ScanTree::new();
        let root = tree.add_root(OsStr::new("R:\\"), &folder()).unwrap();
        let sizes = [5_u64, 50, 7, 50, 1, 30];
        let ids: Vec<NodeId> = sizes
            .iter()
            .enumerate()
            .map(|(index, size)| {
                let name = format!("f{index}");

                tree.add_child(root, OsStr::new(&name), &file(*size, *size))
                    .unwrap()
            })
            .collect();

        let top = largest_files(&tree, 3, SizeBasis::Logical);
        let ranked: Vec<(NodeId, u64)> = top.iter().map(|item| (item.node, item.bytes)).collect();

        assert_eq!(ranked, vec![(ids[1], 50), (ids[3], 50), (ids[5], 30)]);
        assert!(largest_files(&tree, 0, SizeBasis::Logical).is_empty());
        assert_eq!(largest_files(&tree, 100, SizeBasis::Logical).len(), 6);
    }

    #[test]
    fn allocated_basis_ranks_by_disk_use() {
        let mut tree = ScanTree::new();
        let root = tree.add_root(OsStr::new("R:\\"), &folder()).unwrap();
        let sparse = tree
            .add_child(root, OsStr::new("sparse"), &file(1_000, 10))
            .unwrap();
        let dense = tree
            .add_child(root, OsStr::new("dense"), &file(500, 512))
            .unwrap();

        let by_logical = largest_files(&tree, 1, SizeBasis::Logical);
        let by_allocated = largest_files(&tree, 1, SizeBasis::Allocated);

        assert_eq!(by_logical[0].node, sparse);
        assert_eq!(by_allocated[0].node, dense);
    }

    #[test]
    fn folders_rank_by_subtree_total_and_skip_roots() {
        let mut tree = ScanTree::new();
        let root = tree.add_root(OsStr::new("R:\\"), &folder()).unwrap();
        let small = tree
            .add_child(root, OsStr::new("small"), &folder())
            .unwrap();
        let big = tree.add_child(root, OsStr::new("big"), &folder()).unwrap();

        tree.add_child(small, OsStr::new("a"), &file(3, 3)).unwrap();
        tree.add_child(big, OsStr::new("b"), &file(9, 9)).unwrap();
        compute_subtree_totals(&mut tree);

        let top = largest_folders(&tree, 5, SizeBasis::Logical);
        let ranked: Vec<(NodeId, u64)> = top.iter().map(|item| (item.node, item.bytes)).collect();

        assert_eq!(ranked, vec![(big, 9), (small, 3)]);
    }
} // End of mod tests.
