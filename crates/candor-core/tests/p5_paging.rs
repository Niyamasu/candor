//! Phase 5 paging: a synthetic scan tree of at least 2,000,000 nodes, paged through
//! [`TreePager`] the way the GUI's `tree_page` command does, stays within the Phase 1 budgets
//! (PROGRESS.md "Measured numbers", synthetic run of 2,000,000 entries: peak working set
//! 528 MiB, peak commit 560 MiB, CPU 5,000 ms).
//!
//! The tree is built in memory (no disk, nothing under the system drive): one folder of half
//! the nodes, one of an eighth, and the rest in folders of 1,000 files. `CANDOR_P5_PAGING_NODES`
//! raises the node count. The measured numbers are printed on one `p5_paging:` line (run with
//! `--no-capture` to see it).

#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    missing_docs
)]

use std::ffi::OsString;
use std::time::{Duration, Instant};

use candor_core::storage::aggregate::{SizeBasis, compute_subtree_totals};
use candor_core::storage::paging::{
    MAX_PAGE_LIMIT, PageEntry, PagingError, TreePage, TreePageRequest, TreePager, TreeSort,
};
use candor_core::storage::tree::{NodeData, NodeId, ScanTree};
use candor_os::{EntryKind, FileAttributes, ToMessage};

/// The fewest nodes the large test builds.
const MIN_NODES: usize = 2_000_000;
/// The variable that raises the node count.
const NODES_VAR: &str = "CANDOR_P5_PAGING_NODES";
/// Files per folder outside the two large folders.
const GROUP_FILES: usize = 1_000;
/// One mebibyte.
const MIB: u64 = 1_048_576;
/// Phase 1 peak working set budget of the 2,000,000-entry synthetic run.
const BUDGET_WORKING_SET: u64 = 528 * MIB;
/// Phase 1 peak commit budget of the same run.
#[cfg(windows)]
const BUDGET_COMMIT: u64 = 560 * MIB;
/// Phase 1 CPU budget of the same run: no page, and not all pages together, may cost more.
const BUDGET_CPU: Duration = Duration::from_millis(5_000);
/// The page size the GUI asks for.
const PAGE: u32 = MAX_PAGE_LIMIT;

/// The synthetic tree and the folders worth paging through.
struct Synthetic {
    tree: ScanTree,
    root: NodeId,
    huge: NodeId,
    large: NodeId,
} // End of struct Synthetic.

/// One measured page.
struct Measured {
    page: TreePage,
    /// Wall time (reported; it grows when the machine is busy).
    elapsed: Duration,
    /// Process CPU time, what the Phase 1 CPU budget limits.
    cpu: Duration,
} // End of struct Measured.

/// The wall and CPU time of the pages of one folder.
struct PageTimes {
    wall: Vec<Duration>,
    cpu: Vec<Duration>,
} // End of struct PageTimes.

/// The node count asked for (at least [`MIN_NODES`]).
fn node_target() -> usize {
    let asked: usize = std::env::var(NODES_VAR)
        .ok()
        .and_then(|text| text.trim().parse::<usize>().ok())
        .unwrap_or(MIN_NODES);

    asked.max(MIN_NODES)
} // End of fn node_target.

/// The metadata of a folder.
fn folder_data() -> NodeData {
    NodeData {
        kind: EntryKind::Directory,
        logical_size: 0,
        allocated_size: 0,
        attributes: FileAttributes(FileAttributes::DIRECTORY),
        modified: None,
        accessed: None,
        link_count: 1,
    }
} // End of fn folder_data.

/// The metadata of file number `number` (deterministic size, many equal sizes).
fn file_data(number: usize) -> NodeData {
    let spread: u64 = u64::try_from(number).unwrap().wrapping_mul(4_099) % 1_048_576;

    NodeData {
        kind: EntryKind::File,
        logical_size: spread,
        allocated_size: spread.div_ceil(4_096) * 4_096,
        attributes: FileAttributes(FileAttributes::ARCHIVE),
        modified: None,
        accessed: None,
        link_count: 1,
    }
} // End of fn file_data.

/// The name of file number `number` (mixed case, so name order folds case).
fn file_name(number: usize) -> OsString {
    let name: String = if number.is_multiple_of(3) {
        format!("File-{number:08}.DAT")
    } else {
        format!("file-{number:08}.dat")
    };

    OsString::from(name)
} // End of fn file_name.

/// Adds `count` files under `folder`, numbered from `first`.
fn add_files(tree: &mut ScanTree, folder: NodeId, first: usize, count: usize) {
    for number in first..first + count {
        tree.add_child(folder, &file_name(number), &file_data(number))
            .unwrap();
    } // End of for number.
} // End of fn add_files.

/// Builds a tree of at least `target` nodes and stores the folder totals.
fn build_tree(target: usize) -> Synthetic {
    let mut tree = ScanTree::with_capacity(target + GROUP_FILES);
    let root: NodeId = tree
        .add_root(&OsString::from(r"S:\synthetic"), &folder_data())
        .unwrap();
    let huge: NodeId = tree
        .add_child(root, &OsString::from("huge"), &folder_data())
        .unwrap();
    let large: NodeId = tree
        .add_child(root, &OsString::from("large"), &folder_data())
        .unwrap();
    let huge_files: usize = target / 2;
    let large_files: usize = target / 8;

    add_files(&mut tree, huge, 0, huge_files);
    add_files(&mut tree, large, huge_files, large_files);

    let mut next: usize = huge_files + large_files;
    let mut group: usize = 0;

    while tree.len() < target {
        let name = OsString::from(format!("group-{group:05}"));
        let folder: NodeId = tree.add_child(root, &name, &folder_data()).unwrap();

        add_files(&mut tree, folder, next, GROUP_FILES);
        next += GROUP_FILES;
        group += 1;
    } // End of while tree.len.

    compute_subtree_totals(&mut tree);
    Synthetic {
        tree,
        root,
        huge,
        large,
    }
} // End of fn build_tree.

/// Asks for one page and times it.
fn timed_page(
    pager: &mut TreePager,
    tree: &ScanTree,
    node: NodeId,
    offset: u32,
    sort: TreeSort,
) -> Measured {
    let request = TreePageRequest {
        node,
        offset,
        limit: PAGE,
        sort,
        basis: SizeBasis::Logical,
    };
    let cpu_before: Option<Duration> = process_cpu();
    let started = Instant::now();
    let page: TreePage = pager.page(tree, &request).unwrap();
    let elapsed: Duration = started.elapsed();
    let cpu_after: Option<Duration> = process_cpu();
    // Without a CPU counter the wall time stands in: it is never less than the CPU time.
    let cpu: Duration = match (cpu_before, cpu_after) {
        (Some(before), Some(after)) => after.saturating_sub(before),
        _ => elapsed,
    }; // End of match cpu counters.

    Measured { page, elapsed, cpu }
} // End of fn timed_page.

/// The process's CPU time so far, user plus kernel (nextest runs each test in its own
/// process, so a difference is the paging work alone, whatever else the machine runs).
#[cfg(windows)]
fn process_cpu() -> Option<Duration> {
    let cost = candor_os_windows::self_cost::measure().unwrap();

    Some(cost.cpu_time())
} // End of fn process_cpu.

/// No process counter off Windows: the wall time is used instead.
#[cfg(not(windows))]
fn process_cpu() -> Option<Duration> {
    None
} // End of fn process_cpu.

/// True when `entries` are in `sort` order (sizes down, or folded names up).
fn is_in_order(entries: &[PageEntry], sort: TreeSort) -> bool {
    entries.windows(2).all(|pair| match sort {
        TreeSort::SizeDescending => pair[0].bytes >= pair[1].bytes,
        TreeSort::NameAscending => {
            pair[0].display_name.to_lowercase() <= pair[1].display_name.to_lowercase()
        }
    })
} // End of fn is_in_order.

/// Pages through the first, middle and last page of `node` in `sort` order and checks them.
fn page_through(pager: &mut TreePager, tree: &ScanTree, node: NodeId, sort: TreeSort) -> PageTimes {
    let first: Measured = timed_page(pager, tree, node, 0, sort);
    let total: u32 = first.page.total_children;
    let middle: Measured = timed_page(pager, tree, node, total / 2, sort);
    let last: Measured = timed_page(pager, tree, node, total.saturating_sub(PAGE), sort);

    for measured in [&first, &middle, &last] {
        let remaining: u32 = total.saturating_sub(measured.page.offset);
        let expected: usize = usize::try_from(remaining.min(PAGE)).unwrap();

        assert_eq!(measured.page.total_children, total);
        assert_eq!(measured.page.entries.len(), expected);
        assert!(is_in_order(&measured.page.entries, sort), "{sort:?} order");
    } // End of for measured.

    PageTimes {
        wall: vec![first.elapsed, middle.elapsed, last.elapsed],
        cpu: vec![first.cpu, middle.cpu, last.cpu],
    }
} // End of fn page_through.

/// The process's peak working set and peak commit, in bytes.
#[cfg(windows)]
fn peak_memory() -> (u64, u64) {
    let cost = candor_os_windows::self_cost::measure().unwrap();

    (cost.peak_working_set, cost.peak_commit)
} // End of fn peak_memory.

/// No process counters off Windows: only the tree's own accounting is checked.
#[cfg(not(windows))]
fn peak_memory() -> (u64, u64) {
    (0, 0)
} // End of fn peak_memory.

#[test]
fn paging_two_million_nodes_stays_within_the_phase_1_budgets() {
    let target: usize = node_target();
    let built = Instant::now();
    let synthetic: Synthetic = build_tree(target);
    let build_time: Duration = built.elapsed();
    let tree: &ScanTree = &synthetic.tree;
    let mut pager = TreePager::new();
    let mut times: Vec<Duration> = Vec::new();
    let mut cpu_times: Vec<Duration> = Vec::new();

    for node in [synthetic.huge, synthetic.large, synthetic.root] {
        for sort in [TreeSort::SizeDescending, TreeSort::NameAscending] {
            let measured: PageTimes = page_through(&mut pager, tree, node, sort);

            times.extend(measured.wall);
            cpu_times.extend(measured.cpu);
        } // End of for sort.
    } // End of for node.

    let cache_bytes: usize = pager.approximate_heap_bytes();
    let repeat: Measured = timed_page(
        &mut pager,
        tree,
        synthetic.huge,
        PAGE,
        TreeSort::SizeDescending,
    );
    let cache_after_repeat: usize = pager.approximate_heap_bytes();
    let tree_bytes: usize = tree.memory().total();
    let slowest: Duration = times.iter().copied().max().unwrap();
    let all_pages: Duration = times.iter().sum();
    let slowest_cpu: Duration = cpu_times.iter().copied().max().unwrap();
    let all_pages_cpu: Duration = cpu_times.iter().sum();
    let (peak_working_set, peak_commit) = peak_memory();

    println!(
        "p5_paging: nodes={} build_ms={} pages={} slowest_page_ms={} all_pages_ms={} \
         slowest_page_cpu_ms={} all_pages_cpu_ms={} cached_page_us={} tree_bytes={} \
         pager_cache_bytes={} peak_working_set={} peak_commit={}",
        tree.len(),
        build_time.as_millis(),
        times.len(),
        slowest.as_millis(),
        all_pages.as_millis(),
        slowest_cpu.as_millis(),
        all_pages_cpu.as_millis(),
        repeat.elapsed.as_micros(),
        tree_bytes,
        cache_bytes,
        peak_working_set,
        peak_commit,
    );

    assert!(
        tree.len() >= MIN_NODES,
        "the tree has at least 2,000,000 nodes"
    );
    // The budget is CPU time: the wall time is printed, but a busy machine stretches it.
    assert!(
        slowest_cpu <= BUDGET_CPU,
        "slowest page CPU {slowest_cpu:?}"
    );
    assert!(
        all_pages_cpu <= BUDGET_CPU,
        "all pages CPU {all_pages_cpu:?}"
    );
    assert_eq!(
        cache_after_repeat, cache_bytes,
        "a cached folder is not sorted again"
    );
    assert!(
        repeat.elapsed < slowest,
        "a cached page costs less than a first page"
    );

    let tree_and_cache: u64 = u64::try_from(tree_bytes + cache_bytes).unwrap();

    assert!(
        tree_and_cache <= BUDGET_WORKING_SET,
        "tree and cache {tree_and_cache}"
    );

    #[cfg(windows)]
    {
        assert!(
            peak_working_set <= BUDGET_WORKING_SET,
            "peak working set {peak_working_set}"
        );
        assert!(peak_commit <= BUDGET_COMMIT, "peak commit {peak_commit}");
    } // End of block windows budgets.
} // End of fn paging_two_million_nodes_stays_within_the_phase_1_budgets.

/// A small tree: a root with three files and one sub-folder.
fn small_tree() -> Synthetic {
    let mut tree = ScanTree::new();
    let root: NodeId = tree
        .add_root(&OsString::from(r"S:\small"), &folder_data())
        .unwrap();
    let sub: NodeId = tree
        .add_child(root, &OsString::from("sub"), &folder_data())
        .unwrap();

    add_files(&mut tree, root, 1, 3);
    add_files(&mut tree, sub, 10, 2);
    compute_subtree_totals(&mut tree);
    Synthetic {
        tree,
        root,
        huge: sub,
        large: sub,
    }
} // End of fn small_tree.

/// A request for `node` with `limit`.
fn request(node: NodeId, offset: u32, limit: u32) -> TreePageRequest {
    TreePageRequest {
        node,
        offset,
        limit,
        sort: TreeSort::SizeDescending,
        basis: SizeBasis::Logical,
    }
} // End of fn request.

#[test]
fn limit_inside_the_range_is_served_and_outside_it_is_refused() {
    let small: Synthetic = small_tree();
    let mut pager = TreePager::new();
    let served = pager
        .page(&small.tree, &request(small.root, 0, MAX_PAGE_LIMIT))
        .unwrap();
    let zero = pager
        .page(&small.tree, &request(small.root, 0, 0))
        .unwrap_err();
    let above = pager
        .page(&small.tree, &request(small.root, 0, MAX_PAGE_LIMIT + 1))
        .unwrap_err();

    assert_eq!(served.total_children, 4);
    assert_eq!(zero, PagingError::InvalidLimit { limit: 0 });
    assert_eq!(above.to_message().id(), "gui-error-page-limit");
} // End of fn limit_inside_the_range_is_served_and_outside_it_is_refused.

#[test]
fn known_node_is_served_and_unknown_node_is_refused_with_its_message() {
    let small: Synthetic = small_tree();
    let mut pager = TreePager::new();
    let outside: NodeId = NodeId::from_index(small.tree.len()).unwrap();
    let served = pager
        .page(&small.tree, &request(small.huge, 0, 10))
        .unwrap();
    let refused = pager
        .page(&small.tree, &request(outside, 0, 10))
        .unwrap_err();

    assert_eq!(served.entries.len(), 2);
    assert_eq!(refused, PagingError::UnknownNode(outside));
    assert_eq!(refused.to_message().id(), "gui-error-unknown-node");
} // End of fn known_node_is_served_and_unknown_node_is_refused_with_its_message.

#[test]
fn offset_past_the_end_gives_an_empty_page_not_an_error() {
    let small: Synthetic = small_tree();
    let mut pager = TreePager::new();
    let page = pager
        .page(&small.tree, &request(small.root, 50, 10))
        .unwrap();

    assert!(page.entries.is_empty());
    assert_eq!(page.total_children, 4);
} // End of fn offset_past_the_end_gives_an_empty_page_not_an_error.

#[test]
fn clear_drops_the_cache_memory() {
    let small: Synthetic = small_tree();
    let mut pager = TreePager::new();

    pager
        .page(&small.tree, &request(small.root, 0, 10))
        .unwrap();

    let filled: usize = pager.approximate_heap_bytes();

    pager.clear();
    assert!(filled > 0);
    assert_eq!(pager.approximate_heap_bytes(), 0);
} // End of fn clear_drops_the_cache_memory.
