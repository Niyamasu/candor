//! Paged views of a scan tree for front ends (PLAN.md "Graphical interface options": "the
//! frontend asks for one page of children of one node id, sorted by size; the tree is never
//! sent whole").
//!
//! A [`TreePager`] keeps the sorted child order of the folders a front end has opened, so the
//! next page of the same folder costs one slice copy. Ids, not paths, address nodes; the
//! display name in a [`PageEntry`] is for showing only (lossy for names that are not valid
//! UTF-16) and never selects anything.

use std::collections::HashMap;

use candor_os::{EntryKind, Message, ToMessage};

use super::aggregate::{SizeBasis, charged_bytes};
use super::tree::{NodeId, ScanTree};

/// The most entries one page may hold.
pub const MAX_PAGE_LIMIT: u32 = 1_000;

/// The order of a page's entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum TreeSort {
    /// Largest first; ties by name, then by id.
    #[default]
    SizeDescending,
    /// Name A to Z (ordinal, case-insensitive); ties by id.
    NameAscending,
} // End of enum TreeSort.

/// One page request: `limit` children of `node` starting at `offset` in `sort` order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TreePageRequest {
    /// The folder whose children are listed.
    pub node: NodeId,
    /// The first position (0-based) in the sorted children.
    pub offset: u32,
    /// The number of entries wanted (1 to [`MAX_PAGE_LIMIT`]).
    pub limit: u32,
    /// The order.
    pub sort: TreeSort,
    /// Which size orders and is shown.
    pub basis: SizeBasis,
} // End of struct TreePageRequest.

/// One child in a page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageEntry {
    /// The child's id (what the front end sends back).
    pub id: NodeId,
    /// The name for display only.
    pub display_name: String,
    /// The entry kind.
    pub kind: EntryKind,
    /// The bytes it charges on the request's basis (0 for a repeated hard link).
    pub bytes: u64,
    /// True when the child has children of its own.
    pub has_children: bool,
} // End of struct PageEntry.

/// One page of a folder's children.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreePage {
    /// The folder listed.
    pub node: NodeId,
    /// How many children the folder has in total.
    pub total_children: u32,
    /// The position of the first entry.
    pub offset: u32,
    /// The entries, at most the request's limit.
    pub entries: Vec<PageEntry>,
} // End of struct TreePage.

/// Why a page could not be produced.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum PagingError {
    /// The node id does not belong to the tree.
    #[error("unknown node {0:?}")]
    UnknownNode(NodeId),
    /// The limit is 0 or above [`MAX_PAGE_LIMIT`].
    #[error("page limit {limit} is outside 1..={MAX_PAGE_LIMIT}")]
    InvalidLimit {
        /// The limit asked for.
        limit: u32,
    },
} // End of enum PagingError.

impl ToMessage for PagingError {
    fn to_message(&self) -> Message {
        match self {
            Self::UnknownNode(id) => {
                let node: u64 = u64::try_from(id.index()).unwrap_or(u64::MAX);

                Message::new("gui-error-unknown-node").with_arg("node", node)
            }
            Self::InvalidLimit { limit } => Message::new("gui-error-page-limit")
                .with_arg("limit", *limit)
                .with_arg("max", MAX_PAGE_LIMIT),
        } // End of match self.
    } // End of fn to_message.
} // End of impl ToMessage for PagingError.

/// The cache key of one sorted child order.
type OrderKey = (NodeId, TreeSort, SizeBasis);

/// Pages through one scan tree, caching each opened folder's sorted child order.
#[derive(Debug, Default)]
pub struct TreePager {
    orders: HashMap<OrderKey, Vec<NodeId>>,
} // End of struct TreePager.

impl TreePager {
    /// An empty pager.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    } // End of fn new.

    /// Drops every cached order and its memory (call when the tree changes).
    pub fn clear(&mut self) {
        self.orders = HashMap::new();
    } // End of fn clear.

    /// The approximate heap bytes of the cache: the map's slots plus every cached order.
    ///
    /// The cache is bounded by the tree: each node sits in at most one order per
    /// (sort, basis) pair, so it never exceeds four `NodeId`s per node plus the map slots.
    #[must_use]
    pub fn approximate_heap_bytes(&self) -> usize {
        let slot_size: usize = size_of::<(OrderKey, Vec<NodeId>)>();
        let slot_bytes: usize = self.orders.capacity().saturating_mul(slot_size);
        let order_bytes: usize = self
            .orders
            .values()
            .map(|order| order.capacity().saturating_mul(size_of::<NodeId>()))
            .sum();

        slot_bytes.saturating_add(order_bytes)
    } // End of fn approximate_heap_bytes.

    /// One page of `request.node`'s children.
    ///
    /// # Errors
    ///
    /// [`PagingError::UnknownNode`] for an id outside `tree`, [`PagingError::InvalidLimit`]
    /// for a limit of 0 or above [`MAX_PAGE_LIMIT`].
    pub fn page(
        &mut self,
        tree: &ScanTree,
        request: &TreePageRequest,
    ) -> Result<TreePage, PagingError> {
        let is_invalid_limit = request.limit == 0 || request.limit > MAX_PAGE_LIMIT;

        if is_invalid_limit {
            return Err(PagingError::InvalidLimit {
                limit: request.limit,
            });
        } // End of if is_invalid_limit.

        let is_known = tree.node(request.node).is_some();

        if !is_known {
            return Err(PagingError::UnknownNode(request.node));
        } // End of if is_known.

        let key: OrderKey = (request.node, request.sort, request.basis);
        let order: &Vec<NodeId> = self
            .orders
            .entry(key)
            .or_insert_with(|| sorted_children(tree, request));
        let total_children: u32 = u32::try_from(order.len()).unwrap_or(u32::MAX);
        let start: usize = usize::try_from(request.offset).unwrap_or(usize::MAX);
        let count: usize = usize::try_from(request.limit).unwrap_or(0);
        let entries: Vec<PageEntry> = order
            .iter()
            .skip(start)
            .take(count)
            .filter_map(|id| page_entry(tree, *id, request.basis))
            .collect();

        Ok(TreePage {
            node: request.node,
            total_children,
            offset: request.offset,
            entries,
        })
    } // End of fn page.
} // End of impl TreePager.

/// The children of `request.node` in `request.sort` order.
fn sorted_children(tree: &ScanTree, request: &TreePageRequest) -> Vec<NodeId> {
    let mut keyed: Vec<(u64, String, NodeId)> = tree
        .children(request.node)
        .map(|id| sort_key(tree, id, request.basis))
        .collect();

    match request.sort {
        TreeSort::SizeDescending => keyed.sort_unstable_by(|left, right| {
            right
                .0
                .cmp(&left.0)
                .then_with(|| left.1.cmp(&right.1))
                .then_with(|| left.2.cmp(&right.2))
        }),
        TreeSort::NameAscending => keyed.sort_unstable_by(|left, right| {
            left.1.cmp(&right.1).then_with(|| left.2.cmp(&right.2))
        }),
    } // End of match request.sort.

    let mut order: Vec<NodeId> = keyed.into_iter().map(|(_, _, id)| id).collect();

    // The order lives in the cache until the tree changes: keep no spare capacity.
    order.shrink_to_fit();
    order
} // End of fn sorted_children.

/// The size and folded name a child sorts by.
fn sort_key(tree: &ScanTree, id: NodeId, basis: SizeBasis) -> (u64, String, NodeId) {
    let bytes: u64 = tree.node(id).map_or(0, |node| charged_bytes(node, basis));
    let folded: String = tree.name(id).unwrap_or_default().to_lowercase();

    (bytes, folded, id)
} // End of fn sort_key.

/// The page entry of one child, or `None` for an id outside the tree.
fn page_entry(tree: &ScanTree, id: NodeId, basis: SizeBasis) -> Option<PageEntry> {
    let node = tree.node(id)?;
    let display_name: String = tree
        .names()
        .os_name(node.name())
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();

    Some(PageEntry {
        id,
        display_name,
        kind: node.kind(),
        bytes: charged_bytes(node, basis),
        has_children: node.first_child().is_some(),
    })
} // End of fn page_entry.
