/**
 * The paged folder tree behind the Storage page: which nodes are open, which pages of their
 * children are loaded, and the flat list of visible rows the virtual list draws.
 *
 * The tree is never held whole: each open node keeps only the pages already asked for
 * (`tree_page`, {@link PAGE_SIZE} children each). A "more" row stands for children not loaded
 * yet; it is a pseudo row, never counted as an item and never focusable.
 */
import type { EntryView, PageView, RootView } from './views';

/** Children asked for per `tree_page` call. */
export const PAGE_SIZE = 200;

/** One visible folder or file row. */
export interface EntryRow {
  readonly kind: 'entry';
  readonly key: string;
  readonly node: number;
  readonly name: string;
  /** Null for a scanned root (its size is not part of the root view). */
  readonly bytes: number | null;
  readonly hasChildren: boolean;
  readonly depth: number;
  readonly expanded: boolean;
  readonly parent: number | null;
  /** 1-based position among its siblings (aria-posinset). */
  readonly posInSet: number;
  /** All siblings, loaded or not (aria-setsize). */
  readonly setSize: number;
}

/** The pseudo row standing for children not loaded yet. */
export interface MoreRow {
  readonly kind: 'more';
  readonly key: string;
  readonly parent: number;
  readonly depth: number;
}

/** A row of the flat visible list. */
export type TreeRow = EntryRow | MoreRow;

/** What a key press on the tree asks for. */
export type TreeKeyAction =
  | { readonly type: 'focus'; readonly index: number }
  | { readonly type: 'expand'; readonly node: number }
  | { readonly type: 'collapse'; readonly node: number }
  | { readonly type: 'toggle'; readonly node: number };

/** The loaded pages of one node's children. */
interface ChildList {
  readonly entries: EntryView[];
  /** All children, loaded or not; null until the first page arrives. */
  total: number | null;
  loading: boolean;
  /** The last page failed: not asked for again until the node is closed and opened. */
  failed: boolean;
}

/** One row still to be emitted while flattening. */
type PendingRow =
  | { readonly kind: 'entry'; readonly row: Omit<EntryRow, 'expanded' | 'key' | 'kind'> }
  | { readonly kind: 'more'; readonly parent: number; readonly depth: number };

/** The paged tree state; plain (not reactive), so a page of 200 rows costs no proxies. */
export class TreeModel {
  private roots: readonly RootView[] = [];
  private readonly children = new Map<number, ChildList>();
  private readonly expanded = new Set<number>();
  private generationValue = 0;

  /** Changes whenever loaded pages are dropped, so late answers can be ignored. */
  get generation(): number {
    return this.generationValue;
  } // End of getter generation.

  /**
   * Starts over with new scan roots: nothing open, nothing loaded.
   *
   * @param roots - The roots of the new scan.
   */
  setRoots(roots: readonly RootView[]): void {
    this.roots = roots;
    this.expanded.clear();
    this.clearChildren();
  } // End of method setRoots.

  /** Drops every loaded page (after a sort change); open nodes stay open. */
  clearChildren(): void {
    this.children.clear();
    this.generationValue += 1;
  } // End of method clearChildren.

  /** The nodes that are open, in no particular order. */
  expandedNodes(): number[] {
    return [...this.expanded];
  } // End of method expandedNodes.

  /**
   * Opens a node.
   *
   * @param node - The node id.
   */
  expand(node: number): void {
    this.expanded.add(node);
  } // End of method expand.

  /**
   * Closes a node; its loaded pages stay for the next time it opens, and a failed page may be
   * asked for again then.
   *
   * @param node - The node id.
   */
  collapse(node: number): void {
    const list: ChildList | undefined = this.children.get(node);

    this.expanded.delete(node);

    if (list !== undefined) {
      list.failed = false;
    } // End of instruction if.
  } // End of method collapse.

  /**
   * The offset of the next page to ask for, or null when the node is closed, fully loaded,
   * already waiting for a page, or its last page failed (no automatic retry loop).
   *
   * @param node - The node id.
   */
  nextOffset(node: number): number | null {
    const isOpen = this.expanded.has(node);
    const list: ChildList | undefined = this.children.get(node);
    const isWaiting = list !== undefined && (list.loading || list.failed);
    const loaded = list === undefined ? 0 : list.entries.length;
    const total: number | null = list === undefined ? null : list.total;
    const hasMore = total === null || loaded < total;
    const canAsk = isOpen && !isWaiting && hasMore;

    return canAsk ? loaded : null;
  } // End of method nextOffset.

  /**
   * Marks a node as waiting for a page, so the same page is not asked for twice.
   *
   * @param node - The node id.
   */
  markLoading(node: number): void {
    const list: ChildList = this.listOf(node);

    list.loading = true;
  } // End of method markLoading.

  /**
   * Adds a page that arrived; a page from an older generation or out of order is ignored.
   *
   * @param page - The `tree_page` result.
   * @param generation - The {@link generation} when the page was asked for.
   * @returns Whether the page was used.
   */
  addPage(page: PageView, generation: number): boolean {
    const isCurrent = generation === this.generationValue;
    const list: ChildList | undefined = this.children.get(page.node);
    const isExpected = list !== undefined && page.offset === list.entries.length;

    if (!isCurrent || !isExpected) {
      return false;
    } // End of instruction if.

    list.entries.push(...page.entries);
    list.total = page.totalChildren;
    list.loading = false;

    return true;
  } // End of method addPage.

  /**
   * Records a failed page: the waiting mark is cleared and the node is not asked again until
   * it is closed and opened (or the order changes).
   *
   * @param node - The node id.
   * @param generation - The {@link generation} when the page was asked for.
   */
  failPage(node: number, generation: number): void {
    const isCurrent = generation === this.generationValue;
    const list: ChildList | undefined = this.children.get(node);

    if (isCurrent && list !== undefined) {
      list.loading = false;
      list.failed = true;
    } // End of instruction if.
  } // End of method failPage.

  /** The visible rows, depth first, each open node followed by its loaded children. */
  rows(): TreeRow[] {
    const output: TreeRow[] = [];
    const pending: PendingRow[] = this.rootRows().reverse();

    while (pending.length > 0) {
      const next: PendingRow | undefined = pending.pop();

      if (next === undefined) {
        break;
      } // End of instruction if.

      const row: TreeRow = this.toRow(next);

      output.push(row);
      this.pushChildren(row, pending);
    } // End of instruction while.

    return output;
  } // End of method rows.

  /** The pending rows of the scan roots, in order. */
  private rootRows(): PendingRow[] {
    const count = this.roots.length;

    return this.roots.map((root: RootView, index: number): PendingRow => {
      const rootRow: PendingRow = {
        kind: 'entry',
        row: {
          node: root.node,
          name: root.name,
          bytes: null,
          hasChildren: true,
          depth: 0,
          parent: null,
          posInSet: index + 1,
          setSize: count,
        },
      };

      return rootRow;
    }); // End of callback map.
  } // End of method rootRows.

  /** Completes a pending row with its key and open state. */
  private toRow(pending: PendingRow): TreeRow {
    const isEntry = pending.kind === 'entry';

    if (!isEntry) {
      const more: MoreRow = {
        kind: 'more',
        key: `m${pending.parent}`,
        parent: pending.parent,
        depth: pending.depth,
      };

      return more;
    } // End of instruction if.

    const entry: EntryRow = {
      ...pending.row,
      kind: 'entry',
      key: `n${pending.row.node}`,
      expanded: this.expanded.has(pending.row.node),
    };

    return entry;
  } // End of method toRow.

  /** Pushes an open row's loaded children (and its "more" row) so they pop in order. */
  private pushChildren(row: TreeRow, pending: PendingRow[]): void {
    const isOpenEntry = row.kind === 'entry' && row.expanded;

    if (!isOpenEntry) {
      return;
    } // End of instruction if.

    const list: ChildList | undefined = this.children.get(row.node);
    const loaded = list === undefined ? 0 : list.entries.length;
    const total: number | null = list === undefined ? null : list.total;
    const needsMoreRow = total === null || loaded < total;
    const childDepth = row.depth + 1;

    if (needsMoreRow) {
      pending.push({ kind: 'more', parent: row.node, depth: childDepth });
    } // End of instruction if.

    for (let index = loaded - 1; index >= 0; index -= 1) {
      const child: EntryView | undefined = list?.entries[index];

      if (child !== undefined) {
        pending.push(childRow(child, row.node, childDepth, index, total ?? loaded));
      } // End of instruction if.
    } // End of instruction for.
  } // End of method pushChildren.

  /** The child list of a node, created empty on first use. */
  private listOf(node: number): ChildList {
    const existing: ChildList | undefined = this.children.get(node);

    if (existing !== undefined) {
      return existing;
    } // End of instruction if.

    const created: ChildList = { entries: [], total: null, loading: false, failed: false };

    this.children.set(node, created);

    return created;
  } // End of method listOf.
} // End of class TreeModel.

/** The pending row of one loaded child. */
function childRow(
  child: EntryView,
  parent: number,
  depth: number,
  index: number,
  total: number,
): PendingRow {
  const pending: PendingRow = {
    kind: 'entry',
    row: {
      node: child.node,
      name: child.name,
      bytes: child.bytes,
      hasChildren: child.hasChildren,
      depth,
      parent,
      posInSet: index + 1,
      setSize: total,
    },
  };

  return pending;
} // End of function childRow.

/**
 * What a key press on the focused tree row asks for (WAI-ARIA tree pattern): arrows move or
 * open and close, Enter opens or closes, Home and End jump. "More" rows are skipped.
 *
 * @param rows - The visible rows.
 * @param index - The focused row's index.
 * @param key - `KeyboardEvent.key`.
 * @returns The action, or null when the key does nothing here.
 */
export function treeKeyAction(
  rows: readonly TreeRow[],
  index: number,
  key: string,
): TreeKeyAction | null {
  const row: TreeRow | undefined = rows[index];

  if (row === undefined || row.kind !== 'entry') {
    return null;
  } // End of instruction if.

  switch (key) {
    case 'ArrowDown':
      return focusAction(nextEntryIndex(rows, index, 1));
    case 'ArrowUp':
      return focusAction(nextEntryIndex(rows, index, -1));
    case 'Home':
      return focusAction(nextEntryIndex(rows, -1, 1));
    case 'End':
      return focusAction(nextEntryIndex(rows, rows.length, -1));
    case 'ArrowRight':
      return openOrEnter(rows, index, row);
    case 'ArrowLeft':
      return closeOrLeave(rows, row);
    case 'Enter':
      return row.hasChildren ? { type: 'toggle', node: row.node } : null;
    default:
      return null;
  } // End of instruction switch.
} // End of function treeKeyAction.

/** A focus action, or null when there is no row to go to. */
function focusAction(index: number | null): TreeKeyAction | null {
  return index === null ? null : { type: 'focus', index };
} // End of function focusAction.

/** The next entry row from `start` in `step` direction, skipping "more" rows. */
function nextEntryIndex(rows: readonly TreeRow[], start: number, step: 1 | -1): number | null {
  for (let index = start + step; index >= 0 && index < rows.length; index += step) {
    const isEntry = rows[index]?.kind === 'entry';

    if (isEntry) {
      return index;
    } // End of instruction if.
  } // End of instruction for.

  return null;
} // End of function nextEntryIndex.

/** ArrowRight: opens a closed folder, or moves to the first child of an open one. */
function openOrEnter(rows: readonly TreeRow[], index: number, row: EntryRow): TreeKeyAction | null {
  const isClosedFolder = row.hasChildren && !row.expanded;

  if (isClosedFolder) {
    return { type: 'expand', node: row.node };
  } // End of instruction if.

  const next: TreeRow | undefined = rows[index + 1];
  const isFirstChild = next !== undefined && next.kind === 'entry' && next.parent === row.node;

  return isFirstChild ? { type: 'focus', index: index + 1 } : null;
} // End of function openOrEnter.

/** ArrowLeft: closes an open folder, or moves to the parent row. */
function closeOrLeave(rows: readonly TreeRow[], row: EntryRow): TreeKeyAction | null {
  if (row.expanded) {
    return { type: 'collapse', node: row.node };
  } // End of instruction if.

  const parentIndex = rows.findIndex((candidate: TreeRow) => {
    const isParent = candidate.kind === 'entry' && candidate.node === row.parent;

    return isParent;
  }); // End of callback findIndex.
  const hasParent = parentIndex >= 0;

  return hasParent ? { type: 'focus', index: parentIndex } : null;
} // End of function closeOrLeave.
