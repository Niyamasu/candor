<script setup lang="ts">
/**
 * The scanned folders as a virtualized ARIA tree. Only the rows on screen exist in the page;
 * children arrive from `tree_page` in pages of 200 when a folder opens or its "more" row
 * scrolls into view. Keys: Up/Down move, Right opens or enters, Left closes or goes to the
 * parent, Enter opens or closes, Home/End jump.
 */
import { useVirtualizer, type VirtualItem } from '@tanstack/vue-virtual';
import { computed, nextTick, ref, shallowRef, watch } from 'vue';

import { formatBytes } from '../format';
import { treePage } from '../ipc';
import { useLabels } from '../labels';
import { usePageStatus } from '../session';
import {
  PAGE_SIZE,
  TreeModel,
  treeKeyAction,
  type EntryRow,
  type TreeKeyAction,
  type TreeRow,
} from '../tree-model';
import type { PageView, RootView, TreeSort } from '../views';
import StatusLine from './StatusLine.vue';

const props = defineProps<{
  roots: readonly RootView[];
  sort: TreeSort;
}>();

/** The height of one row, in pixels (rows are fixed-size, so nothing is measured). */
const ROW_HEIGHT = 28;
/** Rows drawn above and below the visible window. */
const OVERSCAN = 12;
/** Animation frames to wait for a scrolled-to row to be drawn before focusing it. */
const FOCUS_ATTEMPTS = 4;

const label = useLabels();
const status = usePageStatus();
const model = new TreeModel();
const rows = shallowRef<TreeRow[]>([]);
const activeKey = ref<string | null>(null);
const scrollElement = ref<HTMLElement | null>(null);

const virtualizer = useVirtualizer(
  computed(() => ({
    count: rows.value.length,
    getScrollElement: (): HTMLElement | null => scrollElement.value,
    estimateSize: (): number => ROW_HEIGHT,
    overscan: OVERSCAN,
    getItemKey: (index: number): string => rows.value[index]?.key ?? `i${index}`,
  })),
);

const virtualItems = computed((): VirtualItem[] => virtualizer.value.getVirtualItems());

/** A drawn row: the row and where the virtual list puts it. */
interface DrawnRow {
  readonly row: TreeRow;
  readonly index: number;
  readonly start: number;
}

const drawnRows = computed((): DrawnRow[] =>
  virtualItems.value.flatMap((item: VirtualItem): DrawnRow[] => {
    const row: TreeRow | undefined = rows.value[item.index];

    return row === undefined ? [] : [{ row, index: item.index, start: item.start }];
  }), // End of callback flatMap.
);
const totalHeight = computed((): string => `${virtualizer.value.getTotalSize()}px`);

watch(
  () => props.roots,
  (roots: readonly RootView[]) => {
    model.setRoots(roots);
    activeKey.value = null;
    refreshRows();
  }, // End of callback roots changed.
  { immediate: true },
);

watch(
  () => props.sort,
  () => {
    model.clearChildren();
    refreshRows();

    for (const node of model.expandedNodes()) {
      void loadNextPage(node);
    } // End of instruction for.
  }, // End of callback sort changed.
);

watch(virtualItems, (items: VirtualItem[]) => loadVisibleMoreRows(items));

/** Rebuilds the visible rows and keeps the focused row valid. */
function refreshRows(): void {
  const next: TreeRow[] = model.rows();
  const activeStillShown = next.some((row: TreeRow) => row.key === activeKey.value);

  rows.value = next;

  if (!activeStillShown) {
    activeKey.value = next[0]?.key ?? null;
  } // End of instruction if.
} // End of function refreshRows.

/** Asks for the next page of a node's children, unless it is loaded or already asked for. */
async function loadNextPage(node: number): Promise<void> {
  const offset: number | null = model.nextOffset(node);

  if (offset === null) {
    return;
  } // End of instruction if.

  const generation = model.generation;

  model.markLoading(node);

  const request = { node, offset, limit: PAGE_SIZE, sort: props.sort };
  const page: PageView | null = await status.run(() => treePage(request));

  if (page === null) {
    model.failPage(node, generation);
  } else {
    model.addPage(page, generation);
  } // End of instruction if.

  refreshRows();
} // End of function loadNextPage.

/** Loads the next page of every folder whose "more" row is drawn. */
function loadVisibleMoreRows(items: readonly VirtualItem[]): void {
  for (const item of items) {
    const row: TreeRow | undefined = rows.value[item.index];

    if (row !== undefined && row.kind === 'more') {
      void loadNextPage(row.parent);
    } // End of instruction if.
  } // End of instruction for.
} // End of function loadVisibleMoreRows.

/** Opens a folder and asks for its first page. */
function expand(node: number): void {
  model.expand(node);
  refreshRows();
  void loadNextPage(node);
} // End of function expand.

/** Closes a folder. */
function collapse(node: number): void {
  model.collapse(node);
  refreshRows();
} // End of function collapse.

/** Opens a closed folder or closes an open one. */
function toggle(row: EntryRow): void {
  if (row.expanded) {
    collapse(row.node);
  } else {
    expand(row.node);
  } // End of instruction if.
} // End of function toggle.

/** Makes a row the focused one, scrolls it into view and moves keyboard focus to it. */
async function focusRow(index: number): Promise<void> {
  const row: TreeRow | undefined = rows.value[index];

  if (row === undefined) {
    return;
  } // End of instruction if.

  activeKey.value = row.key;
  virtualizer.value.scrollToIndex(index, { align: 'auto' });

  for (let attempt = 0; attempt < FOCUS_ATTEMPTS; attempt += 1) {
    await nextTick();

    const element: HTMLElement | null = rowElement(row.key);

    if (element !== null) {
      element.focus();

      return;
    } // End of instruction if.

    await nextFrame();
  } // End of instruction for.
} // End of function focusRow.

/** The drawn element of a row, if it is on screen. */
function rowElement(key: string): HTMLElement | null {
  const container: HTMLElement | null = scrollElement.value;

  return container === null ? null : container.querySelector<HTMLElement>(`[data-key="${key}"]`);
} // End of function rowElement.

/** Resolves on the next animation frame. */
function nextFrame(): Promise<void> {
  return new Promise((resolve: () => void) => {
    requestAnimationFrame(() => resolve());
  }); // End of promise nextFrame.
} // End of function nextFrame.

/** Applies one key action. */
function applyAction(action: TreeKeyAction): void {
  switch (action.type) {
    case 'focus':
      void focusRow(action.index);
      break;
    case 'expand':
      expand(action.node);
      break;
    case 'collapse':
      collapse(action.node);
      break;
    case 'toggle':
      toggleNode(action.node);
      break;
  } // End of instruction switch.
} // End of function applyAction.

/** Toggles the row of `node`, if it is shown. */
function toggleNode(node: number): void {
  const row: TreeRow | undefined = rows.value.find(
    (candidate: TreeRow) => candidate.kind === 'entry' && candidate.node === node,
  );

  if (row !== undefined && row.kind === 'entry') {
    toggle(row);
  } // End of instruction if.
} // End of function toggleNode.

/** Handles a key press on the focused row. */
function onKeydown(event: KeyboardEvent): void {
  const index = rows.value.findIndex((row: TreeRow) => row.key === activeKey.value);
  const action: TreeKeyAction | null = treeKeyAction(rows.value, index, event.key);

  if (action === null) {
    return;
  } // End of instruction if.

  event.preventDefault();
  applyAction(action);
} // End of function onKeydown.

/** A click focuses the row and opens or closes it. */
function onRowClick(row: EntryRow, index: number): void {
  void focusRow(index);

  if (row.hasChildren) {
    toggle(row);
  } // End of instruction if.
} // End of function onRowClick.

/** The accessible name of a row: its name and, when known, its size. */
function rowName(row: EntryRow): string {
  return row.bytes === null ? row.name : `${row.name}, ${formatBytes(row.bytes)}`;
} // End of function rowName.

/** The size column of a row (empty for a root, whose size the root view does not carry). */
function sizeText(row: EntryRow): string {
  return row.bytes === null ? '' : formatBytes(row.bytes);
} // End of function sizeText.

/** The open/closed marker of a folder row (hidden from screen readers: aria-expanded says it). */
function toggleGlyph(row: EntryRow): string {
  const closedGlyph = '\u25B8';
  const openGlyph = '\u25BE';

  return row.hasChildren ? (row.expanded ? openGlyph : closedGlyph) : '';
} // End of function toggleGlyph.

/** The position and indent of an entry row (applied through CSSOM, allowed by the CSP). */
function entryStyle(row: EntryRow, start: number): Record<string, string> {
  const indent = row.depth * 1.25 + 0.5;
  const style: Record<string, string> = {
    transform: `translateY(${start}px)`,
    paddingInlineStart: `${indent}rem`,
  };

  return style;
} // End of function entryStyle.

/** The position of a "more" row. */
function moreStyle(start: number): Record<string, string> {
  const style: Record<string, string> = { transform: `translateY(${start}px)` };

  return style;
} // End of function moreStyle.
</script>

<template>
  <div class="tree-view">
    <div
      ref="scrollElement"
      class="tree-scroll"
      role="tree"
      :aria-label="label('gui-label-tree')"
      :aria-busy="status.busy.value"
      @keydown="onKeydown"
    >
      <div class="tree-spacer" role="presentation" :style="{ height: totalHeight }">
        <template v-for="drawn in drawnRows" :key="drawn.row.key">
          <div
            v-if="drawn.row.kind === 'entry'"
            class="tree-row"
            role="treeitem"
            :data-key="drawn.row.key"
            :tabindex="drawn.row.key === activeKey ? 0 : -1"
            :aria-label="rowName(drawn.row)"
            :aria-level="drawn.row.depth + 1"
            :aria-expanded="drawn.row.hasChildren ? drawn.row.expanded : undefined"
            :aria-setsize="drawn.row.setSize"
            :aria-posinset="drawn.row.posInSet"
            :aria-selected="drawn.row.key === activeKey"
            :style="entryStyle(drawn.row, drawn.start)"
            @click="onRowClick(drawn.row, drawn.index)"
          >
            <span class="tree-toggle" aria-hidden="true">{{ toggleGlyph(drawn.row) }}</span>
            <span class="tree-name">{{ drawn.row.name }}</span>
            <span class="tree-size">{{ sizeText(drawn.row) }}</span>
          </div>
          <div
            v-else
            class="tree-row tree-more"
            aria-hidden="true"
            :data-more="drawn.row.key"
            :style="moreStyle(drawn.start)"
          >
            {{ label('gui-label-loading') }}
          </div>
        </template>
      </div>
    </div>
    <StatusLine :busy="status.busy.value" :error="status.error.value" />
  </div>
</template>
