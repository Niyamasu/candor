//! The storage page: scan a folder, then page through its tree one folder at a time (the tree
//! is never sent whole; PLAN.md "Millions of nodes").
//!
//! `scan_start` runs the read-only scan on Tauri's blocking pool, so the window stays
//! responsive while it walks. Every failure reaches the frontend as a rendered Fluent message
//! (`gui-*` ids here, the core's ids for scan and paging errors), never as `Display` text.

use std::path::{Path, PathBuf};

use candor_core::storage::RunControl;
use candor_core::storage::aggregate::{SizeBasis, own_bytes};
use candor_core::storage::paging::{PageEntry, TreePage, TreePageRequest, TreeSort};
use candor_core::storage::scan::{ScanOptions, ScanOutcome, scan};
use candor_core::storage::tree::{NodeId, ScanTree};
use candor_os::{CancelToken, Message, NullProgress};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager, State};

use crate::error::GuiError;
use crate::state::{GuiState, lock};

/// The message id of a page asked for before any scan finished.
pub const NO_SCAN_ID: &str = "gui-error-no-scan";

/// The message id of a scan root that is not an absolute path.
pub const RELATIVE_ROOT_ID: &str = "gui-error-scan-root";

/// The message id of a scan whose worker stopped before returning a result.
pub const SCAN_STOPPED_ID: &str = "gui-error-scan-stopped";

/// The message id of a node number outside the current scan (shared with the core's
/// `PagingError::UnknownNode`).
pub const UNKNOWN_NODE_ID: &str = "gui-error-unknown-node";

/// The order the frontend asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SortView {
    /// Largest first.
    #[default]
    SizeDescending,
    /// Name A to Z.
    NameAscending,
} // End of enum SortView.

/// One scanned root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RootView {
    /// The node id to page through.
    pub node: u32,
    /// The display name.
    pub name: String,
    /// The bytes of the whole subtree on the logical basis.
    pub bytes: u64,
} // End of struct RootView.

/// The result of a scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanView {
    /// The scanned roots.
    pub roots: Vec<RootView>,
    /// Files counted.
    pub files: u64,
    /// Folders counted.
    pub folders: u64,
    /// Rendered limitations ("what" sentences).
    pub limitations: Vec<String>,
} // End of struct ScanView.

/// One child in a page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EntryView {
    /// The node id (what the frontend sends back).
    pub node: u32,
    /// The display name.
    pub name: String,
    /// Bytes charged on the logical basis.
    pub bytes: u64,
    /// True when the entry can be opened.
    pub has_children: bool,
} // End of struct EntryView.

/// One page of a folder's children.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PageView {
    /// The folder listed.
    pub node: u32,
    /// How many children the folder has.
    pub total_children: u32,
    /// The position of the first entry.
    pub offset: u32,
    /// The entries.
    pub entries: Vec<EntryView>,
} // End of struct PageView.

/// Scans `root` read-only on the blocking pool and keeps the tree for paging.
///
/// # Errors
///
/// [`GuiError`] `gui-error-scan-root` for a relative root, `gui-error-scan-stopped` when the
/// worker stopped, or the core's message when the scan cannot start.
#[tauri::command]
pub async fn scan_start(app: AppHandle, root: String) -> Result<ScanView, GuiError> {
    let worker_app: AppHandle = app.clone();
    let worker = tauri::async_runtime::spawn_blocking(move || scan_in_app(&worker_app, &root));
    let joined: Result<Result<ScanView, GuiError>, tauri::Error> = worker.await;

    joined.unwrap_or_else(|_| Err(app_error(&app, SCAN_STOPPED_ID)))
} // End of fn scan_start.

/// One page of `node`'s children.
///
/// # Errors
///
/// [`GuiError`] `gui-error-no-scan` before a scan, or the paging error's message.
#[tauri::command]
pub fn tree_page(
    state: State<'_, GuiState>,
    node: u32,
    offset: u32,
    limit: u32,
    sort: SortView,
) -> Result<PageView, GuiError> {
    page_of(&state, node, offset, limit, sort)
} // End of fn tree_page.

/// Scans `root` with `state.volume` and stores the tree (replacing the previous scan and its
/// cached page orders).
///
/// # Errors
///
/// [`GuiError`] `gui-error-scan-root` for a relative root, or the core's message when the
/// scan cannot start.
pub fn start_scan(state: &GuiState, root: &str) -> Result<ScanView, GuiError> {
    let root_path: PathBuf = absolute_root(state, root)?;
    let outcome: ScanOutcome = scan_root(state, &root_path)?;
    let view: ScanView = scan_view(state, &outcome);

    store_tree(state, outcome.tree);
    Ok(view)
} // End of fn start_scan.

/// One page of `node`'s children from the stored tree.
///
/// # Errors
///
/// [`GuiError`] `gui-error-no-scan` before a scan, `gui-error-unknown-node` for a bad id, or
/// `gui-error-page-limit` for a limit outside the allowed range.
pub fn page_of(
    state: &GuiState,
    node: u32,
    offset: u32,
    limit: u32,
    sort: SortView,
) -> Result<PageView, GuiError> {
    let mut session = lock(&state.scan);
    let session = &mut *session;
    let Some(tree) = session.tree.as_ref() else {
        return Err(GuiError::from_message(
            &state.text,
            &Message::new(NO_SCAN_ID),
        ));
    }; // End of let-else tree.
    let node_id: NodeId = node_id_of(state, node)?;
    let request = TreePageRequest {
        node: node_id,
        offset,
        limit,
        sort: sort_of(sort),
        basis: SizeBasis::Logical,
    };
    let page: TreePage = session
        .pager
        .page(tree, &request)
        .map_err(|failure| GuiError::new(&state.text, &failure))?;

    Ok(page_view(&page))
} // End of fn page_of.

/// Runs the scan with the managed state (the blocking worker's body).
fn scan_in_app(app: &AppHandle, root: &str) -> Result<ScanView, GuiError> {
    let Some(state) = app.try_state::<GuiState>() else {
        return Err(unrendered(SCAN_STOPPED_ID));
    }; // End of let-else state.

    start_scan(&state, root)
} // End of fn scan_in_app.

/// The error `id` rendered with the managed state's text.
fn app_error(app: &AppHandle, id: &'static str) -> GuiError {
    match app.try_state::<GuiState>() {
        Some(state) => GuiError::from_message(&state.text, &Message::new(id)),
        None => unrendered(id),
    } // End of match try_state.
} // End of fn app_error.

/// An error that cannot be rendered because no text is managed: it carries its id as text.
fn unrendered(id: &'static str) -> GuiError {
    GuiError {
        message_id: id.to_owned(),
        text: id.to_owned(),
    }
} // End of fn unrendered.

/// `root` as an absolute path; a relative root would depend on the process's current folder.
fn absolute_root(state: &GuiState, root: &str) -> Result<PathBuf, GuiError> {
    let path: PathBuf = PathBuf::from(root);
    let is_absolute = path.is_absolute();

    if is_absolute {
        Ok(path)
    } else {
        Err(GuiError::from_message(
            &state.text,
            &Message::new(RELATIVE_ROOT_ID),
        ))
    } // End of if is_absolute.
} // End of fn absolute_root.

/// Scans one root read-only with no progress sink.
fn scan_root(state: &GuiState, root: &Path) -> Result<ScanOutcome, GuiError> {
    let roots: Vec<PathBuf> = vec![root.to_path_buf()];
    let cancel = CancelToken::new();
    let progress = NullProgress;
    let control = RunControl::new(&cancel, &progress);

    scan(
        state.volume.as_ref(),
        &roots,
        &ScanOptions::default(),
        control,
    )
    .map_err(|failure| GuiError::new(&state.text, &failure))
} // End of fn scan_root.

/// The view of a finished scan.
fn scan_view(state: &GuiState, outcome: &ScanOutcome) -> ScanView {
    let limitations: Vec<String> = outcome
        .limitations
        .iter()
        .map(|limitation| state.text.render_or_id(limitation.what()))
        .collect();

    ScanView {
        roots: root_views(&outcome.tree),
        files: outcome.counters.files,
        folders: outcome.counters.directories,
        limitations,
    }
} // End of fn scan_view.

/// Replaces the stored tree and drops the page orders of the previous one.
fn store_tree(state: &GuiState, tree: ScanTree) {
    let mut session = lock(&state.scan);

    session.pager.clear();
    session.tree = Some(tree);
} // End of fn store_tree.

/// The roots of `tree` as views.
fn root_views(tree: &ScanTree) -> Vec<RootView> {
    tree.roots()
        .iter()
        .map(|root| root_view(tree, *root))
        .collect()
} // End of fn root_views.

/// The view of one root: its name and subtree total (stored by the scan's aggregation).
fn root_view(tree: &ScanTree, root: NodeId) -> RootView {
    let name: String = tree.name(root).unwrap_or_default().to_owned();
    let bytes: u64 = tree
        .node(root)
        .map_or(0, |node| own_bytes(node, SizeBasis::Logical));

    RootView {
        node: node_number(root),
        name,
        bytes,
    }
} // End of fn root_view.

/// The node id of a number sent by the frontend.
fn node_id_of(state: &GuiState, node: u32) -> Result<NodeId, GuiError> {
    let index: usize = usize::try_from(node).unwrap_or(usize::MAX);

    NodeId::from_index(index).ok_or_else(|| {
        let message = Message::new(UNKNOWN_NODE_ID).with_arg("node", node);

        GuiError::from_message(&state.text, &message)
    })
} // End of fn node_id_of.

/// The number the frontend uses for `id`.
fn node_number(id: NodeId) -> u32 {
    u32::try_from(id.index()).unwrap_or(u32::MAX)
} // End of fn node_number.

/// The core order of a frontend order.
fn sort_of(sort: SortView) -> TreeSort {
    match sort {
        SortView::SizeDescending => TreeSort::SizeDescending,
        SortView::NameAscending => TreeSort::NameAscending,
    } // End of match sort.
} // End of fn sort_of.

/// The view of one core page.
fn page_view(page: &TreePage) -> PageView {
    PageView {
        node: node_number(page.node),
        total_children: page.total_children,
        offset: page.offset,
        entries: page.entries.iter().map(entry_view).collect(),
    }
} // End of fn page_view.

/// The view of one page entry.
fn entry_view(entry: &PageEntry) -> EntryView {
    EntryView {
        node: node_number(entry.id),
        name: entry.display_name.clone(),
        bytes: entry.bytes,
        has_children: entry.has_children,
    }
} // End of fn entry_view.
