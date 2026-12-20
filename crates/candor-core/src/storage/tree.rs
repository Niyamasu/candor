//! The scan tree: an arena of fixed-size nodes, a name interner and a file-key side table.
//!
//! Memory model (PLAN.md A.4.4): `N × size_of::<Node>() + U × (L + per-name overhead) + side
//! tables`, for N nodes and U distinct names of average L bytes. No node stores a path or its
//! own name bytes; paths are rebuilt from parent links only when needed. File keys are kept in
//! a side table only for the nodes that need one (hard-linked files and plan items).
//!
//! Invariant: a node is always created after its parent, so its id is greater than its
//! parent's. Iterating ids in reverse therefore visits children before parents, which is what
//! subtree totals need.

use std::borrow::Cow;
use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::hash::{BuildHasher, RandomState};
use std::path::PathBuf;

use candor_os::{EntryKind, FileAttributes, FileKey, FileTime};

/// The sentinel stored in link fields for "no node".
const NO_NODE: u32 = u32::MAX;

/// The maximum number of nodes one tree holds (every id below the sentinel).
pub const MAX_NODES: usize = NO_NODE as usize;

/// The index of a node in its tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NodeId(u32);

impl NodeId {
    /// The position of this node in the tree's node array.
    #[must_use]
    pub fn index(self) -> usize {
        self.0 as usize
    } // End of fn index.

    /// The id at `index`, when it is below [`MAX_NODES`].
    #[must_use]
    pub fn from_index(index: usize) -> Option<Self> {
        let value: u32 = u32::try_from(index).ok()?;
        let is_sentinel = value == NO_NODE;

        if is_sentinel { None } else { Some(Self(value)) }
    } // End of fn from_index.
} // End of impl NodeId.

impl fmt::Display for NodeId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "#{}", self.0)
    } // End of fn fmt.
} // End of impl fmt::Display for NodeId.

/// Converts a raw link field to an optional id.
fn link(raw: u32) -> Option<NodeId> {
    let is_none = raw == NO_NODE;

    if is_none { None } else { Some(NodeId(raw)) }
} // End of fn link.

/// The id of an interned name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NameId(u32);

/// Per-node flags packed into one byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct NodeFlags(u8);

impl NodeFlags {
    /// The entry itself could not be read completely (it has a scan issue).
    pub const HAS_ISSUE: u8 = 0b0000_0001;
    /// Some entry below this one could not be read: its totals are "at least".
    pub const SIZE_INCOMPLETE: u8 = 0b0000_0010;
    /// The node has an entry in the file-key side table.
    pub const HAS_FILE_KEY: u8 = 0b0000_0100;
    /// The file's bytes are charged to another node with the same file key (a hard link).
    pub const CHARGED_ELSEWHERE: u8 = 0b0000_1000;

    /// True when every bit of `flag` is set.
    #[must_use]
    pub fn contains(self, flag: u8) -> bool {
        self.0 & flag == flag
    } // End of fn contains.

    /// The raw bits.
    #[must_use]
    pub fn bits(self) -> u8 {
        self.0
    } // End of fn bits.
} // End of impl NodeFlags.

/// One entry of the scan tree. Fixed size; see the module docs for the memory model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    parent: u32,
    first_child: u32,
    next_sibling: u32,
    name: NameId,
    logical_size: u64,
    allocated_size: u64,
    modified: u64,
    accessed: u64,
    attributes: FileAttributes,
    link_count: u16,
    kind: EntryKind,
    flags: NodeFlags,
} // End of struct Node.

impl Node {
    /// The parent node; `None` for a root.
    #[must_use]
    pub fn parent(&self) -> Option<NodeId> {
        link(self.parent)
    } // End of fn parent.

    /// The most recently added child.
    #[must_use]
    pub fn first_child(&self) -> Option<NodeId> {
        link(self.first_child)
    } // End of fn first_child.

    /// The next sibling in the parent's child list.
    #[must_use]
    pub fn next_sibling(&self) -> Option<NodeId> {
        link(self.next_sibling)
    } // End of fn next_sibling.

    /// The interned name.
    #[must_use]
    pub fn name(&self) -> NameId {
        self.name
    } // End of fn name.

    /// The entry kind.
    #[must_use]
    pub fn kind(&self) -> EntryKind {
        self.kind
    } // End of fn kind.

    /// Logical size in bytes (the entry's own size; aggregation may store totals here).
    #[must_use]
    pub fn logical_size(&self) -> u64 {
        self.logical_size
    } // End of fn logical_size.

    /// Allocated size in bytes.
    #[must_use]
    pub fn allocated_size(&self) -> u64 {
        self.allocated_size
    } // End of fn allocated_size.

    /// The attribute bits.
    #[must_use]
    pub fn attributes(&self) -> FileAttributes {
        self.attributes
    } // End of fn attributes.

    /// The last-write time, when known.
    #[must_use]
    pub fn modified(&self) -> Option<FileTime> {
        stored_time(self.modified)
    } // End of fn modified.

    /// The last-access time, when known.
    #[must_use]
    pub fn accessed(&self) -> Option<FileTime> {
        stored_time(self.accessed)
    } // End of fn accessed.

    /// The hard-link count (saturated at 65,535; NTFS allows at most 1,024).
    #[must_use]
    pub fn link_count(&self) -> u32 {
        u32::from(self.link_count)
    } // End of fn link_count.

    /// The flags.
    #[must_use]
    pub fn flags(&self) -> NodeFlags {
        self.flags
    } // End of fn flags.

    /// Replaces the logical size (aggregation stores subtree totals this way).
    pub fn set_logical_size(&mut self, bytes: u64) {
        self.logical_size = bytes;
    } // End of fn set_logical_size.

    /// Replaces the allocated size.
    pub fn set_allocated_size(&mut self, bytes: u64) {
        self.allocated_size = bytes;
    } // End of fn set_allocated_size.

    /// Sets the given flag bits.
    pub fn insert_flags(&mut self, flags: u8) {
        self.flags.0 |= flags;
    } // End of fn insert_flags.
} // End of impl Node.

/// Converts a stored time (0 = unknown) to an option.
fn stored_time(raw: u64) -> Option<FileTime> {
    let is_unknown = raw == 0;

    if is_unknown {
        None
    } else {
        Some(FileTime(raw))
    }
} // End of fn stored_time.

/// The metadata a new node is created from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodeData {
    /// The entry kind.
    pub kind: EntryKind,
    /// Logical size in bytes.
    pub logical_size: u64,
    /// Allocated size in bytes.
    pub allocated_size: u64,
    /// Attribute bits.
    pub attributes: FileAttributes,
    /// Last-write time.
    pub modified: Option<FileTime>,
    /// Last-access time.
    pub accessed: Option<FileTime>,
    /// Hard-link count (1 for most files).
    pub link_count: u32,
} // End of struct NodeData.

/// Why the tree refused an operation.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum TreeError {
    /// The tree already holds [`MAX_NODES`] nodes.
    #[error("scan tree is full at {limit} nodes")]
    CapacityExceeded {
        /// The node limit.
        limit: usize,
    },
    /// The node id does not belong to this tree.
    #[error("unknown node {0}")]
    UnknownNode(NodeId),
    /// The name buffer reached its 4 GiB addressing limit.
    #[error("name buffer is full")]
    NameBufferFull,
} // End of enum TreeError.

/// Ids that share one name hash.
#[derive(Debug, Clone)]
enum NameBucket {
    One(NameId),
    Many(Vec<NameId>),
} // End of enum NameBucket.

impl NameBucket {
    /// The ids in this bucket.
    fn ids(&self) -> &[NameId] {
        match self {
            Self::One(id) => std::slice::from_ref(id),
            Self::Many(ids) => ids,
        } // End of match self.
    } // End of fn ids.

    /// Adds an id to this bucket.
    fn push(&mut self, id: NameId) {
        match self {
            Self::One(first) => *self = Self::Many(vec![*first, id]),
            Self::Many(ids) => ids.push(id),
        } // End of match self.
    } // End of fn push.
} // End of impl NameBucket.

/// Stores each distinct name once in one text buffer.
///
/// Names that are valid Unicode are deduplicated through a hash-to-ids map, so the name bytes
/// are never stored twice. Names that are not valid Unicode (unpaired UTF-16 surrogates on
/// Windows) keep their exact form in a small side table and a lossy form in the buffer.
#[derive(Debug, Clone, Default)]
pub struct NameInterner {
    text: String,
    spans: Vec<(u32, u32)>,
    lookup: HashMap<u64, NameBucket>,
    hasher: RandomState,
    raw: HashMap<NameId, OsString>,
} // End of struct NameInterner.

impl NameInterner {
    /// Creates an empty interner.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    } // End of fn new.

    /// Returns the id of `name`, adding it when it is new.
    ///
    /// # Errors
    ///
    /// [`TreeError::NameBufferFull`] when the buffer or the id space is exhausted.
    pub fn intern(&mut self, name: &OsStr) -> Result<NameId, TreeError> {
        match name.to_str() {
            Some(text) => self.intern_text(text),
            None => self.intern_raw(name),
        } // End of match to_str.
    } // End of fn intern.

    /// Interns a valid Unicode name, reusing an existing id when the name is known.
    fn intern_text(&mut self, text: &str) -> Result<NameId, TreeError> {
        let hash: u64 = self.hasher.hash_one(text);

        if let Some(existing) = self.find(hash, text) {
            return Ok(existing);
        } // End of if let existing.

        let id: NameId = self.push_text(text)?;

        match self.lookup.get_mut(&hash) {
            Some(bucket) => bucket.push(id),
            None => {
                self.lookup.insert(hash, NameBucket::One(id));
            }
        } // End of match lookup.

        Ok(id)
    } // End of fn intern_text.

    /// Finds the id of a known Unicode name.
    fn find(&self, hash: u64, text: &str) -> Option<NameId> {
        let bucket: &NameBucket = self.lookup.get(&hash)?;

        bucket
            .ids()
            .iter()
            .copied()
            .find(|id| self.text(*id) == Some(text))
    } // End of fn find.

    /// Interns a name that is not valid Unicode; such names are not deduplicated.
    fn intern_raw(&mut self, name: &OsStr) -> Result<NameId, TreeError> {
        let lossy: Cow<'_, str> = name.to_string_lossy();
        let id: NameId = self.push_text(&lossy)?;

        self.raw.insert(id, name.to_os_string());
        Ok(id)
    } // End of fn intern_raw.

    /// Appends text to the buffer and records its span.
    fn push_text(&mut self, text: &str) -> Result<NameId, TreeError> {
        let start: u32 = u32::try_from(self.text.len()).map_err(|_| TreeError::NameBufferFull)?;
        let length: u32 = u32::try_from(text.len()).map_err(|_| TreeError::NameBufferFull)?;
        let fits_buffer = start.checked_add(length).is_some();
        let id_value: u32 =
            u32::try_from(self.spans.len()).map_err(|_| TreeError::NameBufferFull)?;

        if !fits_buffer {
            return Err(TreeError::NameBufferFull);
        } // End of if not fits_buffer.

        self.text.push_str(text);
        self.spans.push((start, length));
        Ok(NameId(id_value))
    } // End of fn push_text.

    /// The name as text (lossy for names that are not valid Unicode).
    #[must_use]
    pub fn text(&self, id: NameId) -> Option<&str> {
        let (start, length) = *self.spans.get(id.0 as usize)?;
        let begin: usize = start as usize;
        let end: usize = begin.checked_add(length as usize)?;

        self.text.get(begin..end)
    } // End of fn text.

    /// The exact name, as the OS returned it.
    #[must_use]
    pub fn os_name(&self, id: NameId) -> Option<Cow<'_, OsStr>> {
        match self.raw.get(&id) {
            Some(raw) => Some(Cow::Borrowed(raw.as_os_str())),
            None => self.text(id).map(|text| Cow::Borrowed(OsStr::new(text))),
        } // End of match raw.
    } // End of fn os_name.

    /// The number of distinct names.
    #[must_use]
    pub fn len(&self) -> usize {
        self.spans.len()
    } // End of fn len.

    /// True when no name was interned.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.spans.is_empty()
    } // End of fn is_empty.

    /// An approximation of the heap bytes held (capacities times element sizes; hash-table
    /// control bytes counted as one byte per slot). The budget harness measures the real use.
    #[must_use]
    pub fn approximate_heap_bytes(&self) -> usize {
        let text_bytes: usize = self.text.capacity();
        let span_bytes: usize = self.spans.capacity() * size_of::<(u32, u32)>();
        let lookup_slot: usize = size_of::<(u64, NameBucket)>() + 1;
        let lookup_bytes: usize = self.lookup.capacity() * lookup_slot;
        let raw_slot: usize = size_of::<(NameId, OsString)>() + 1;
        let raw_bytes: usize = self.raw.capacity() * raw_slot;

        text_bytes + span_bytes + lookup_bytes + raw_bytes
    } // End of fn approximate_heap_bytes.
} // End of impl NameInterner.

/// Approximate heap use of a tree, by part.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TreeMemory {
    /// The node array.
    pub node_bytes: usize,
    /// The name interner.
    pub name_bytes: usize,
    /// The roots list and the file-key side table.
    pub side_table_bytes: usize,
} // End of struct TreeMemory.

impl TreeMemory {
    /// The sum of all parts.
    #[must_use]
    pub fn total(&self) -> usize {
        self.node_bytes + self.name_bytes + self.side_table_bytes
    } // End of fn total.
} // End of impl TreeMemory.

/// The arena holding one scan's entries.
#[derive(Debug, Clone, Default)]
pub struct ScanTree {
    nodes: Vec<Node>,
    names: NameInterner,
    roots: Vec<NodeId>,
    file_keys: HashMap<NodeId, FileKey>,
} // End of struct ScanTree.

impl ScanTree {
    /// Creates an empty tree.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    } // End of fn new.

    /// Creates an empty tree with room for `nodes` nodes.
    #[must_use]
    pub fn with_capacity(nodes: usize) -> Self {
        Self {
            nodes: Vec::with_capacity(nodes),
            ..Self::default()
        }
    } // End of fn with_capacity.

    /// Adds a scan root. Its name is the root's full path, so paths rebuild from it.
    ///
    /// # Errors
    ///
    /// [`TreeError::CapacityExceeded`] or [`TreeError::NameBufferFull`].
    pub fn add_root(&mut self, path: &OsStr, data: &NodeData) -> Result<NodeId, TreeError> {
        let id: NodeId = self.push_node(NO_NODE, path, data)?;

        self.roots.push(id);
        Ok(id)
    } // End of fn add_root.

    /// Adds a child under `parent`. Children are listed most recent first.
    ///
    /// # Errors
    ///
    /// [`TreeError::UnknownNode`] when `parent` is not in this tree, or the capacity errors.
    pub fn add_child(
        &mut self,
        parent: NodeId,
        name: &OsStr,
        data: &NodeData,
    ) -> Result<NodeId, TreeError> {
        let parent_first_child: u32 = self
            .nodes
            .get(parent.index())
            .map(|node| node.first_child)
            .ok_or(TreeError::UnknownNode(parent))?;
        let id: NodeId = self.push_node(parent.0, name, data)?;

        self.link_child(parent, id, parent_first_child)?;
        Ok(id)
    } // End of fn add_child.

    /// Makes `child` the first child of `parent`, ahead of `previous_first`.
    fn link_child(
        &mut self,
        parent: NodeId,
        child: NodeId,
        previous_first: u32,
    ) -> Result<(), TreeError> {
        let child_node: &mut Node = self
            .nodes
            .get_mut(child.index())
            .ok_or(TreeError::UnknownNode(child))?;

        child_node.next_sibling = previous_first;

        let parent_node: &mut Node = self
            .nodes
            .get_mut(parent.index())
            .ok_or(TreeError::UnknownNode(parent))?;

        parent_node.first_child = child.0;
        Ok(())
    } // End of fn link_child.

    /// Interns the name and appends a node.
    fn push_node(
        &mut self,
        parent: u32,
        name: &OsStr,
        data: &NodeData,
    ) -> Result<NodeId, TreeError> {
        let id: NodeId = NodeId::from_index(self.nodes.len())
            .ok_or(TreeError::CapacityExceeded { limit: MAX_NODES })?;
        let name_id: NameId = self.names.intern(name)?;
        let node: Node = new_node(parent, name_id, data);

        self.nodes.push(node);
        Ok(id)
    } // End of fn push_node.

    /// The node with this id.
    #[must_use]
    pub fn node(&self, id: NodeId) -> Option<&Node> {
        self.nodes.get(id.index())
    } // End of fn node.

    /// The node with this id, for updating sizes and flags.
    #[must_use]
    pub fn node_mut(&mut self, id: NodeId) -> Option<&mut Node> {
        self.nodes.get_mut(id.index())
    } // End of fn node_mut.

    /// The number of nodes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.nodes.len()
    } // End of fn len.

    /// True when the tree has no nodes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    } // End of fn is_empty.

    /// The scan roots, in the order they were added.
    #[must_use]
    pub fn roots(&self) -> &[NodeId] {
        &self.roots
    } // End of fn roots.

    /// Every node id in creation order: parents always before their children.
    pub fn ids(&self) -> impl DoubleEndedIterator<Item = NodeId> + ExactSizeIterator + use<> {
        let count: u32 = u32::try_from(self.nodes.len()).unwrap_or(NO_NODE);

        (0..count).map(NodeId)
    } // End of fn ids.

    /// The children of `id`, most recently added first.
    #[must_use]
    pub fn children(&self, id: NodeId) -> Children<'_> {
        let next: u32 = self.node(id).map_or(NO_NODE, |node| node.first_child);

        Children { tree: self, next }
    } // End of fn children.

    /// The node's name as text (the full path for a root).
    #[must_use]
    pub fn name(&self, id: NodeId) -> Option<&str> {
        let node: &Node = self.node(id)?;

        self.names.text(node.name)
    } // End of fn name.

    /// Rebuilds the node's full path from its parent links.
    #[must_use]
    pub fn path(&self, id: NodeId) -> Option<PathBuf> {
        let mut segments: Vec<Cow<'_, OsStr>> = Vec::new();
        let mut current: Option<NodeId> = Some(id);

        while let Some(node_id) = current {
            let node: &Node = self.node(node_id)?;
            let segment: Cow<'_, OsStr> = self.names.os_name(node.name)?;

            segments.push(segment);
            current = node.parent();
        } // End of while let current.

        let path: PathBuf = segments.iter().rev().collect();

        Some(path)
    } // End of fn path.

    /// Records the file key of a node (hard-linked files and plan items).
    ///
    /// # Errors
    ///
    /// [`TreeError::UnknownNode`] when `id` is not in this tree.
    pub fn set_file_key(&mut self, id: NodeId, key: FileKey) -> Result<(), TreeError> {
        let node: &mut Node = self
            .nodes
            .get_mut(id.index())
            .ok_or(TreeError::UnknownNode(id))?;

        node.insert_flags(NodeFlags::HAS_FILE_KEY);
        self.file_keys.insert(id, key);
        Ok(())
    } // End of fn set_file_key.

    /// The file key recorded for a node.
    #[must_use]
    pub fn file_key(&self, id: NodeId) -> Option<FileKey> {
        self.file_keys.get(&id).copied()
    } // End of fn file_key.

    /// The name interner.
    #[must_use]
    pub fn names(&self) -> &NameInterner {
        &self.names
    } // End of fn names.

    /// Approximate heap use, by part (see [`NameInterner::approximate_heap_bytes`]).
    #[must_use]
    pub fn memory(&self) -> TreeMemory {
        let node_bytes: usize = self.nodes.capacity() * size_of::<Node>();
        let name_bytes: usize = self.names.approximate_heap_bytes();
        let root_bytes: usize = self.roots.capacity() * size_of::<NodeId>();
        let key_slot: usize = size_of::<(NodeId, FileKey)>() + 1;
        let key_bytes: usize = self.file_keys.capacity() * key_slot;

        TreeMemory {
            node_bytes,
            name_bytes,
            side_table_bytes: root_bytes + key_bytes,
        }
    } // End of fn memory.
} // End of impl ScanTree.

/// Builds a node with no children from its input data.
fn new_node(parent: u32, name: NameId, data: &NodeData) -> Node {
    let link_count: u16 = u16::try_from(data.link_count).unwrap_or(u16::MAX);
    let modified: u64 = data.modified.map_or(0, |time| time.0);
    let accessed: u64 = data.accessed.map_or(0, |time| time.0);

    Node {
        parent,
        first_child: NO_NODE,
        next_sibling: NO_NODE,
        name,
        logical_size: data.logical_size,
        allocated_size: data.allocated_size,
        modified,
        accessed,
        attributes: data.attributes,
        link_count,
        kind: data.kind,
        flags: NodeFlags::default(),
    }
} // End of fn new_node.

/// Iterator over a node's children.
#[derive(Debug, Clone)]
pub struct Children<'a> {
    tree: &'a ScanTree,
    next: u32,
} // End of struct Children.

impl Iterator for Children<'_> {
    type Item = NodeId;

    fn next(&mut self) -> Option<NodeId> {
        let id: NodeId = link(self.next)?;
        let node: &Node = self.tree.node(id)?;

        self.next = node.next_sibling;
        Some(id)
    } // End of fn next.
} // End of impl Iterator for Children.

#[cfg(test)]
mod tests {
    use super::*;
    use candor_os::{FileId, VolumeSerial};

    fn file(size: u64) -> NodeData {
        NodeData {
            kind: EntryKind::File,
            logical_size: size,
            allocated_size: size,
            attributes: FileAttributes::default(),
            modified: Some(FileTime(5)),
            accessed: None,
            link_count: 1,
        }
    } // End of fn file.

    fn directory() -> NodeData {
        NodeData {
            kind: EntryKind::Directory,
            attributes: FileAttributes(FileAttributes::DIRECTORY),
            ..file(0)
        }
    } // End of fn directory.

    #[test]
    fn node_size_is_fixed_at_56_bytes() {
        // The memory budget depends on this number (PLAN.md A.4.4); change it deliberately.
        assert_eq!(size_of::<Node>(), 56);
    } // End of fn node_size_is_fixed_at_56_bytes.

    #[test]
    fn paths_rebuild_from_parent_links() {
        let mut tree = ScanTree::new();
        let root = tree.add_root(OsStr::new("D:\\data"), &directory()).unwrap();
        let folder = tree
            .add_child(root, OsStr::new("photos"), &directory())
            .unwrap();
        let photo = tree
            .add_child(folder, OsStr::new("a.jpg"), &file(10))
            .unwrap();

        let expected: PathBuf = ["D:\\data", "photos", "a.jpg"].iter().collect();

        assert_eq!(tree.path(photo), Some(expected));
        assert_eq!(tree.node(photo).unwrap().parent(), Some(folder));
        assert_eq!(tree.roots(), &[root]);
    } // End of fn paths_rebuild_from_parent_links.

    #[test]
    fn children_are_listed_most_recent_first() {
        let mut tree = ScanTree::new();
        let root = tree.add_root(OsStr::new("R"), &directory()).unwrap();
        let first = tree.add_child(root, OsStr::new("1"), &file(1)).unwrap();
        let second = tree.add_child(root, OsStr::new("2"), &file(2)).unwrap();

        let children: Vec<NodeId> = tree.children(root).collect();

        assert_eq!(children, vec![second, first]);
        assert_eq!(tree.children(first).count(), 0);
    } // End of fn children_are_listed_most_recent_first.

    #[test]
    fn repeated_names_are_stored_once() {
        let mut tree = ScanTree::new();
        let root = tree.add_root(OsStr::new("R"), &directory()).unwrap();
        let left = tree
            .add_child(root, OsStr::new("left"), &directory())
            .unwrap();
        let right = tree
            .add_child(root, OsStr::new("right"), &directory())
            .unwrap();
        let one = tree
            .add_child(left, OsStr::new("desktop.ini"), &file(1))
            .unwrap();
        let two = tree
            .add_child(right, OsStr::new("desktop.ini"), &file(1))
            .unwrap();

        assert_eq!(
            tree.node(one).unwrap().name(),
            tree.node(two).unwrap().name()
        );
        assert_eq!(tree.names().len(), 4);
        assert_eq!(tree.name(two), Some("desktop.ini"));
    } // End of fn repeated_names_are_stored_once.

    #[test]
    fn parents_always_have_smaller_ids() {
        let mut tree = ScanTree::new();
        let root = tree.add_root(OsStr::new("R"), &directory()).unwrap();
        let folder = tree.add_child(root, OsStr::new("f"), &directory()).unwrap();
        tree.add_child(folder, OsStr::new("x"), &file(3)).unwrap();

        for id in tree.ids() {
            let parent = tree.node(id).unwrap().parent();

            assert!(parent.is_none_or(|parent_id| parent_id < id));
        }
    } // End of fn parents_always_have_smaller_ids.

    #[test]
    fn file_keys_live_in_the_side_table() {
        let mut tree = ScanTree::new();
        let root = tree.add_root(OsStr::new("R"), &directory()).unwrap();
        let linked = tree.add_child(root, OsStr::new("h"), &file(3)).unwrap();
        let key = FileKey {
            volume: VolumeSerial(7),
            file: FileId(9),
        };

        tree.set_file_key(linked, key).unwrap();

        assert_eq!(tree.file_key(linked), Some(key));
        assert_eq!(tree.file_key(root), None);
        assert!(
            tree.node(linked)
                .unwrap()
                .flags()
                .contains(NodeFlags::HAS_FILE_KEY)
        );
    } // End of fn file_keys_live_in_the_side_table.

    #[test]
    fn unknown_parent_is_an_error_not_a_panic() {
        let mut tree = ScanTree::new();
        let stranger = NodeId::from_index(5).unwrap();

        let result = tree.add_child(stranger, OsStr::new("x"), &file(1));

        assert_eq!(result, Err(TreeError::UnknownNode(stranger)));
        assert!(tree.is_empty());
    } // End of fn unknown_parent_is_an_error_not_a_panic.

    #[test]
    fn times_and_link_counts_round_trip() {
        let mut tree = ScanTree::new();
        let data = NodeData {
            link_count: 70_000,
            ..file(1)
        };
        let root = tree.add_root(OsStr::new("R"), &data).unwrap();
        let node = tree.node(root).unwrap();

        assert_eq!(node.modified(), Some(FileTime(5)));
        assert_eq!(node.accessed(), None);
        assert_eq!(node.link_count(), u32::from(u16::MAX));
    } // End of fn times_and_link_counts_round_trip.

    #[cfg(windows)]
    #[test]
    fn names_that_are_not_unicode_keep_their_exact_form() {
        use std::os::windows::ffi::OsStringExt;

        let unpaired: OsString = OsString::from_wide(&[0x0061, 0xD800]);
        let mut tree = ScanTree::new();
        let root = tree.add_root(OsStr::new("R"), &directory()).unwrap();
        let odd = tree.add_child(root, &unpaired, &file(1)).unwrap();

        let rebuilt: PathBuf = tree.path(odd).unwrap();

        assert_eq!(rebuilt.file_name(), Some(unpaired.as_os_str()));
    } // End of fn names_that_are_not_unicode_keep_their_exact_form.

    #[test]
    fn memory_estimate_counts_the_node_array() {
        let tree = ScanTree::with_capacity(1_000);
        let memory: TreeMemory = tree.memory();

        assert!(memory.node_bytes >= 1_000 * size_of::<Node>());
        assert!(memory.total() >= memory.node_bytes);
    } // End of fn memory_estimate_counts_the_node_array.
} // End of mod tests.
