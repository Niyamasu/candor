//! Size accounting tests over hand-built trees.

use std::ffi::OsStr;
use std::path::PathBuf;

use candor_os::{EntryKind, FileAttributes, MediaKind, VolumeInfo};

use super::*;
use crate::storage::tree::NodeData;

fn file(logical: u64, allocated: u64) -> NodeData {
    NodeData {
        kind: EntryKind::File,
        logical_size: logical,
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

/// R:\ { a.TXT 10/16, docs { b.txt 5/8, c.jpg 100/104 (and a hard-link repeat of it) },
/// .gitignore 1/4 }
fn sample() -> (ScanTree, NodeId, NodeId) {
    let mut tree = ScanTree::new();
    let root = tree.add_root(OsStr::new("R:\\"), &folder()).unwrap();
    let docs = tree.add_child(root, OsStr::new("docs"), &folder()).unwrap();

    tree.add_child(root, OsStr::new("a.TXT"), &file(10, 16))
        .unwrap();
    tree.add_child(docs, OsStr::new("b.txt"), &file(5, 8))
        .unwrap();
    tree.add_child(docs, OsStr::new("c.jpg"), &file(100, 104))
        .unwrap();

    let repeat = tree
        .add_child(docs, OsStr::new("c-link.jpg"), &file(100, 104))
        .unwrap();

    tree.node_mut(repeat)
        .unwrap()
        .insert_flags(NodeFlags::CHARGED_ELSEWHERE);
    tree.add_child(root, OsStr::new(".gitignore"), &file(1, 4))
        .unwrap();
    compute_subtree_totals(&mut tree);
    (tree, root, docs)
}

#[test]
fn folder_totals_sum_charged_children_once() {
    let (tree, root, docs) = sample();
    let root_node = tree.node(root).unwrap();
    let docs_node = tree.node(docs).unwrap();

    assert_eq!(docs_node.logical_size(), 105);
    assert_eq!(docs_node.allocated_size(), 112);
    assert_eq!(root_node.logical_size(), 116);
    assert_eq!(root_node.allocated_size(), 132);
}

#[test]
fn totals_are_idempotent() {
    let (mut tree, root, _) = sample();

    compute_subtree_totals(&mut tree);

    assert_eq!(tree.node(root).unwrap().logical_size(), 116);
}

#[test]
fn incompleteness_propagates_to_every_ancestor() {
    let (mut tree, root, docs) = sample();
    let deep = tree.add_child(docs, OsStr::new("deep"), &folder()).unwrap();

    tree.node_mut(deep)
        .unwrap()
        .insert_flags(NodeFlags::HAS_ISSUE);
    compute_subtree_totals(&mut tree);

    assert!(is_incomplete(tree.node(docs).unwrap()));
    assert!(is_incomplete(tree.node(root).unwrap()));
    assert!(size_account(&tree).incomplete);
}

#[test]
fn account_counts_files_folders_and_shared_bytes() {
    let (tree, _, _) = sample();
    let account = size_account(&tree);

    assert_eq!(account.logical, 116);
    assert_eq!(account.allocated, 132);
    assert_eq!(account.files, 4);
    assert_eq!(account.folders, 2);
    assert_eq!(account.shared_link_bytes, 100);
    assert!(!account.incomplete);
}

#[test]
fn folder_breakdown_is_largest_first_and_sums_to_the_parent() {
    let (tree, root, docs) = sample();
    let rows = folder_breakdown(&tree, root, SizeBasis::Logical);
    let sizes: Vec<u64> = rows.iter().map(|row| row.logical).collect();
    let docs_rows = folder_breakdown(&tree, docs, SizeBasis::Allocated);
    let docs_sum: u64 = docs_rows.iter().map(|row| row.allocated).sum();

    assert_eq!(sizes, vec![105, 10, 1]);
    assert_eq!(rows[0].node, docs);
    assert_eq!(docs_sum, 112);
}

#[test]
fn type_totals_group_case_insensitively() {
    let (tree, _, _) = sample();
    let totals = type_totals(&tree, SizeBasis::Logical);
    let summary: Vec<(&str, u64, u64)> = totals
        .iter()
        .map(|total| (total.extension.as_str(), total.files, total.logical))
        .collect();

    assert_eq!(summary, vec![("jpg", 1, 100), ("txt", 2, 15), ("", 1, 1)]);
}

#[test]
fn root_sizes_list_each_root() {
    let (mut tree, root, _) = sample();
    let other = tree.add_root(OsStr::new("S:\\"), &folder()).unwrap();

    tree.add_child(other, OsStr::new("big"), &file(500, 512))
        .unwrap();
    compute_subtree_totals(&mut tree);

    let rows = root_sizes(&tree, SizeBasis::Logical);
    let order: Vec<NodeId> = rows.iter().map(|row| row.node).collect();

    assert_eq!(order, vec![other, root]);
    assert_eq!(size_account(&tree).logical, 616);
}

fn volume(id: &str, total: u64, free: u64) -> VolumeInfo {
    VolumeInfo {
        id: id.to_owned(),
        mount_points: vec![PathBuf::from(format!("{id}:\\"))],
        label: None,
        file_system: "NTFS".to_owned(),
        serial: None,
        total_bytes: total,
        free_bytes: free,
        available_bytes: free,
        cluster_size: Some(4096),
        media: MediaKind::Fixed,
        is_system: false,
    }
}

#[test]
fn drives_are_ordered_by_used_space() {
    let volumes = [
        volume("C", 100, 90),
        volume("D", 100, 10),
        volume("E", 5, 9),
    ];
    let usage = drive_usage(&volumes);
    let order: Vec<(&str, u64)> = usage
        .iter()
        .map(|drive| (drive.volume.id.as_str(), drive.used_bytes))
        .collect();

    assert_eq!(order, vec![("D", 90), ("C", 10), ("E", 0)]);
}
