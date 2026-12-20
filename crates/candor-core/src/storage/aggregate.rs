//! Size accounting: subtree totals (logical and allocated), totals per drive, folder and file
//! type, sorted largest first. A hard-linked file is charged once.
//!
//! [`compute_subtree_totals`] stores each folder's total in its node, so a folder's size is
//! always the sum of what its children charge: a name flagged `CHARGED_ELSEWHERE` charges 0
//! and keeps its own size for display. The scanner runs it before returning its tree.

use std::cmp::Reverse;
use std::collections::HashMap;
use std::path::Path;

use candor_os::{EntryKind, VolumeInfo};

use super::tree::{Node, NodeFlags, NodeId, ScanTree};

/// Which size an ordering or total uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum SizeBasis {
    /// The file length (what the user sees as "size").
    #[default]
    Logical,
    /// The space taken on disk (compression, sparse files and WOF make it differ).
    Allocated,
} // End of enum SizeBasis.

/// True for nodes that hold children: folders, including cloud placeholder folders.
#[must_use]
pub fn is_folder(node: &Node) -> bool {
    let kind: EntryKind = node.kind();
    let is_placeholder_folder =
        kind == EntryKind::CloudPlaceholder && node.attributes().is_directory();

    kind == EntryKind::Directory || is_placeholder_folder
} // End of fn is_folder.

/// True for nodes that are files, including cloud placeholder files.
#[must_use]
pub fn is_file(node: &Node) -> bool {
    let kind: EntryKind = node.kind();
    let is_placeholder_file =
        kind == EntryKind::CloudPlaceholder && !node.attributes().is_directory();

    kind == EntryKind::File || is_placeholder_file
} // End of fn is_file.

/// True when the node's bytes are charged to another name of the same file.
#[must_use]
pub fn is_charged_elsewhere(node: &Node) -> bool {
    node.flags().contains(NodeFlags::CHARGED_ELSEWHERE)
} // End of fn is_charged_elsewhere.

/// True when the node, or something below it, could not be read completely.
#[must_use]
pub fn is_incomplete(node: &Node) -> bool {
    let flags: NodeFlags = node.flags();

    flags.contains(NodeFlags::HAS_ISSUE) || flags.contains(NodeFlags::SIZE_INCOMPLETE)
} // End of fn is_incomplete.

/// The bytes a node charges to its parent on `basis` (0 for a repeated hard link).
#[must_use]
pub fn charged_bytes(node: &Node, basis: SizeBasis) -> u64 {
    let is_repeat = is_charged_elsewhere(node);

    if is_repeat { 0 } else { own_bytes(node, basis) }
} // End of fn charged_bytes.

/// The size stored in a node on `basis` (a folder's total after aggregation).
#[must_use]
pub fn own_bytes(node: &Node, basis: SizeBasis) -> u64 {
    match basis {
        SizeBasis::Logical => node.logical_size(),
        SizeBasis::Allocated => node.allocated_size(),
    } // End of match basis.
} // End of fn own_bytes.

/// Stores every folder's subtree totals in its node and flags `SIZE_INCOMPLETE` up the tree.
///
/// Folders are reset to 0 first, so calling it again gives the same result. Runs in one
/// pass over the nodes in reverse creation order (children before parents).
pub fn compute_subtree_totals(tree: &mut ScanTree) {
    reset_folder_sizes(tree);

    let ids: Vec<NodeId> = tree.ids().rev().collect();

    for id in ids {
        add_to_parent(tree, id);
    } // End of for id.
} // End of fn compute_subtree_totals.

/// Sets every folder's sizes to 0 before totals are added.
fn reset_folder_sizes(tree: &mut ScanTree) {
    let folders: Vec<NodeId> = tree
        .ids()
        .filter(|id| tree.node(*id).is_some_and(is_folder))
        .collect();

    for id in folders {
        if let Some(node) = tree.node_mut(id) {
            node.set_logical_size(0);
            node.set_allocated_size(0);
        } // End of if let node.
    } // End of for id.
} // End of fn reset_folder_sizes.

/// Adds one node's charged sizes and incompleteness to its parent.
fn add_to_parent(tree: &mut ScanTree, id: NodeId) {
    let Some(node) = tree.node(id) else {
        return;
    }; // End of let-else node.
    let Some(parent) = node.parent() else {
        return;
    }; // End of let-else parent.
    let logical: u64 = charged_bytes(node, SizeBasis::Logical);
    let allocated: u64 = charged_bytes(node, SizeBasis::Allocated);
    let is_child_incomplete = is_incomplete(node);

    if let Some(parent_node) = tree.node_mut(parent) {
        let new_logical: u64 = parent_node.logical_size().saturating_add(logical);
        let new_allocated: u64 = parent_node.allocated_size().saturating_add(allocated);

        parent_node.set_logical_size(new_logical);
        parent_node.set_allocated_size(new_allocated);

        if is_child_incomplete {
            parent_node.insert_flags(NodeFlags::SIZE_INCOMPLETE);
        } // End of if is_child_incomplete.
    } // End of if let parent_node.
} // End of fn add_to_parent.

/// Totals over a whole tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SizeAccount {
    /// Logical bytes charged (each file key once).
    pub logical: u64,
    /// Allocated bytes charged (each file key once).
    pub allocated: u64,
    /// Files (cloud placeholders included; extra hard-link names excluded).
    pub files: u64,
    /// Folders, roots included.
    pub folders: u64,
    /// Symbolic links, junctions and other name surrogates.
    pub links: u64,
    /// Logical bytes of extra hard-link names, not charged again.
    pub shared_link_bytes: u64,
    /// True when any root is incomplete: totals are "at least".
    pub incomplete: bool,
} // End of struct SizeAccount.

/// Counts and sums the whole tree (after [`compute_subtree_totals`]).
#[must_use]
pub fn size_account(tree: &ScanTree) -> SizeAccount {
    let mut account = SizeAccount::default();

    for id in tree.ids() {
        if let Some(node) = tree.node(id) {
            add_to_account(&mut account, node);
        } // End of if let node.
    } // End of for id.

    account
} // End of fn size_account.

/// Adds one node to the account.
fn add_to_account(account: &mut SizeAccount, node: &Node) {
    let is_root = node.parent().is_none();
    let is_repeat = is_charged_elsewhere(node);
    let is_container = is_folder(node);
    let is_plain_file = is_file(node);

    if is_root {
        account.logical = account
            .logical
            .saturating_add(charged_bytes(node, SizeBasis::Logical));
        account.allocated = account
            .allocated
            .saturating_add(charged_bytes(node, SizeBasis::Allocated));
        account.incomplete |= is_incomplete(node);
    } // End of if is_root.

    if is_container {
        account.folders = account.folders.saturating_add(1);
    } else if is_repeat {
        account.shared_link_bytes = account
            .shared_link_bytes
            .saturating_add(node.logical_size());
    } else if is_plain_file {
        account.files = account.files.saturating_add(1);
    } else {
        account.links = account.links.saturating_add(1);
    } // End of if is_container.
} // End of fn add_to_account.

/// One row of a size listing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SizeEntry {
    /// The node.
    pub node: NodeId,
    /// Logical bytes it charges.
    pub logical: u64,
    /// Allocated bytes it charges.
    pub allocated: u64,
    /// True when the sizes are "at least".
    pub incomplete: bool,
} // End of struct SizeEntry.

/// Builds the row of one node.
fn size_entry(id: NodeId, node: &Node) -> SizeEntry {
    SizeEntry {
        node: id,
        logical: charged_bytes(node, SizeBasis::Logical),
        allocated: charged_bytes(node, SizeBasis::Allocated),
        incomplete: is_incomplete(node),
    }
} // End of fn size_entry.

/// The bytes of a row on `basis`.
fn entry_bytes(entry: &SizeEntry, basis: SizeBasis) -> u64 {
    match basis {
        SizeBasis::Logical => entry.logical,
        SizeBasis::Allocated => entry.allocated,
    } // End of match basis.
} // End of fn entry_bytes.

/// Sorts rows largest first; ties keep creation order.
fn sort_largest_first(entries: &mut [SizeEntry], basis: SizeBasis) {
    entries.sort_by_key(|entry| (Reverse(entry_bytes(entry, basis)), entry.node));
} // End of fn sort_largest_first.

/// The scan roots with their totals, largest first.
#[must_use]
pub fn root_sizes(tree: &ScanTree, basis: SizeBasis) -> Vec<SizeEntry> {
    let mut entries: Vec<SizeEntry> = tree
        .roots()
        .iter()
        .filter_map(|id| tree.node(*id).map(|node| size_entry(*id, node)))
        .collect();

    sort_largest_first(&mut entries, basis);
    entries
} // End of fn root_sizes.

/// The children of `folder` with what each charges, largest first.
#[must_use]
pub fn folder_breakdown(tree: &ScanTree, folder: NodeId, basis: SizeBasis) -> Vec<SizeEntry> {
    let mut entries: Vec<SizeEntry> = tree
        .children(folder)
        .filter_map(|id| tree.node(id).map(|node| size_entry(id, node)))
        .collect();

    sort_largest_first(&mut entries, basis);
    entries
} // End of fn folder_breakdown.

/// Totals of one file type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypeTotal {
    /// The lowercase extension without its dot; empty for files without one.
    pub extension: String,
    /// Files of this type (extra hard-link names excluded).
    pub files: u64,
    /// Logical bytes charged.
    pub logical: u64,
    /// Allocated bytes charged.
    pub allocated: u64,
} // End of struct TypeTotal.

/// Totals per file extension, largest first on `basis` (ties by extension).
#[must_use]
pub fn type_totals(tree: &ScanTree, basis: SizeBasis) -> Vec<TypeTotal> {
    let mut totals: HashMap<String, TypeTotal> = HashMap::new();
    let mut key = String::new();

    for id in tree.ids() {
        let Some(node) = tree.node(id) else {
            continue;
        }; // End of let-else node.
        let is_counted = is_file(node) && !is_charged_elsewhere(node);

        if is_counted {
            lowercase_extension(tree.name(id).unwrap_or_default(), &mut key);
            add_type_total(&mut totals, &key, node);
        } // End of if is_counted.
    } // End of for id.

    let mut ordered: Vec<TypeTotal> = totals.into_values().collect();

    ordered.sort_by(|left, right| {
        let left_bytes: u64 = type_bytes(left, basis);
        let right_bytes: u64 = type_bytes(right, basis);

        right_bytes
            .cmp(&left_bytes)
            .then_with(|| left.extension.cmp(&right.extension))
    });
    ordered
} // End of fn type_totals.

/// Writes the lowercase extension of `name` into `key` (reused to avoid an allocation per
/// file). A name with only a leading dot, such as `.gitignore`, has no extension.
fn lowercase_extension(name: &str, key: &mut String) {
    let extension: &str = Path::new(name)
        .extension()
        .and_then(|value| value.to_str())
        .unwrap_or_default();

    key.clear();
    key.extend(extension.chars().flat_map(char::to_lowercase));
} // End of fn lowercase_extension.

/// Adds one file to its type's total.
fn add_type_total(totals: &mut HashMap<String, TypeTotal>, key: &str, node: &Node) {
    let is_new_type = !totals.contains_key(key);

    if is_new_type {
        let empty = TypeTotal {
            extension: key.to_owned(),
            files: 0,
            logical: 0,
            allocated: 0,
        };

        totals.insert(key.to_owned(), empty);
    } // End of if is_new_type.

    let Some(total) = totals.get_mut(key) else {
        return;
    }; // End of let-else total.

    total.files = total.files.saturating_add(1);
    total.logical = total.logical.saturating_add(node.logical_size());
    total.allocated = total.allocated.saturating_add(node.allocated_size());
} // End of fn add_type_total.

/// The bytes of a type total on `basis`.
fn type_bytes(total: &TypeTotal, basis: SizeBasis) -> u64 {
    match basis {
        SizeBasis::Logical => total.logical,
        SizeBasis::Allocated => total.allocated,
    } // End of match basis.
} // End of fn type_bytes.

/// Space use of one mounted volume.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriveUsage {
    /// The volume as the OS reported it.
    pub volume: VolumeInfo,
    /// Bytes in use (total minus free).
    pub used_bytes: u64,
} // End of struct DriveUsage.

/// The volumes with their used space, most used first (ties by volume id).
#[must_use]
pub fn drive_usage(volumes: &[VolumeInfo]) -> Vec<DriveUsage> {
    let mut usage: Vec<DriveUsage> = volumes
        .iter()
        .map(|volume| DriveUsage {
            volume: volume.clone(),
            used_bytes: volume.total_bytes.saturating_sub(volume.free_bytes),
        })
        .collect();

    usage.sort_by(|left, right| {
        right
            .used_bytes
            .cmp(&left.used_bytes)
            .then_with(|| left.volume.id.cmp(&right.volume.id))
    });
    usage
} // End of fn drive_usage.

#[cfg(test)]
mod tests;
