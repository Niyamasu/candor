import { describe, expect, it } from 'vitest';

import { PAGE_SIZE, TreeModel, treeKeyAction, type TreeRow } from '../src/tree-model';
import type { EntryView, PageView } from '../src/views';

/** A page of `count` synthetic children of `node`, numbered from `offset`. */
function syntheticPage(node: number, offset: number, count: number, total: number): PageView {
  const entries: EntryView[] = Array.from({ length: count }, (_unused, position) => ({
    node: node * 10_000_000 + offset + position + 1,
    name: `item-${offset + position}`,
    bytes: total - offset - position,
    hasChildren: position === 0,
  }));

  return { node, totalChildren: total, offset, entries };
} // End of function syntheticPage.

/** The kinds and keys of the rows, for compact assertions. */
function keys(rows: readonly TreeRow[]): string[] {
  return rows.map((row) => row.key);
} // End of function keys.

describe('TreeModel', () => {
  it('shows the roots, then an open node with a "more" row until its first page arrives', () => {
    const model = new TreeModel();

    model.setRoots([{ node: 1, name: 'D:\\' }, { node: 2, name: 'E:\\' }]);

    expect(keys(model.rows())).toEqual(['n1', 'n2']);

    model.expand(1);

    expect(keys(model.rows())).toEqual(['n1', 'm1', 'n2']);
    expect(model.nextOffset(1)).toBe(0);
  });

  it('pages through a node of two million children 200 at a time', () => {
    const model = new TreeModel();
    const total = 2_000_000;

    model.setRoots([{ node: 1, name: 'D:\\' }]);
    model.expand(1);

    for (let page = 0; page < 3; page += 1) {
      const offset = model.nextOffset(1) ?? -1;

      expect(offset).toBe(page * PAGE_SIZE);

      model.markLoading(1);

      expect(model.nextOffset(1)).toBeNull();
      expect(model.addPage(syntheticPage(1, offset, PAGE_SIZE, total), model.generation)).toBe(true);
    } // End of instruction for.

    const rows = model.rows();
    const entries = rows.filter((row) => row.kind === 'entry');
    const lastChild = rows[rows.length - 2];

    expect(rows).toHaveLength(1 + 3 * PAGE_SIZE + 1);
    expect(entries).toHaveLength(1 + 3 * PAGE_SIZE);
    expect(rows[rows.length - 1]?.kind).toBe('more');
    expect(lastChild?.kind === 'entry' ? [lastChild.posInSet, lastChild.setSize, lastChild.depth] : []).toEqual([
      600,
      total,
      1,
    ]);
    expect(model.nextOffset(1)).toBe(600);
  });

  it('drops a late page after a sort change and an out-of-order page', () => {
    const model = new TreeModel();

    model.setRoots([{ node: 1, name: 'D:\\' }]);
    model.expand(1);
    model.markLoading(1);

    const oldGeneration = model.generation;

    model.clearChildren();

    expect(model.addPage(syntheticPage(1, 0, 5, 5), oldGeneration)).toBe(false);
    expect(model.nextOffset(1)).toBe(0);

    model.markLoading(1);

    expect(model.addPage(syntheticPage(1, 200, 5, 400), model.generation)).toBe(false);
    expect(model.addPage(syntheticPage(1, 0, 5, 5), model.generation)).toBe(true);
    expect(model.nextOffset(1)).toBeNull();
    expect(keys(model.rows())).toHaveLength(6);
  });

  it('does not ask again for a failed page until the folder is closed and opened', () => {
    const model = new TreeModel();

    model.setRoots([{ node: 1, name: 'D:\\' }]);
    model.expand(1);
    model.markLoading(1);
    model.failPage(1, model.generation);

    expect(model.nextOffset(1)).toBeNull();
    expect(keys(model.rows())).toEqual(['n1', 'm1']);

    model.collapse(1);
    model.expand(1);

    expect(model.nextOffset(1)).toBe(0);
  });

  it('keeps loaded pages of a closed node and shows nothing below it', () => {
    const model = new TreeModel();

    model.setRoots([{ node: 1, name: 'D:\\' }]);
    model.expand(1);
    model.markLoading(1);
    model.addPage(syntheticPage(1, 0, 3, 3), model.generation);
    model.collapse(1);

    expect(keys(model.rows())).toEqual(['n1']);
    expect(model.nextOffset(1)).toBeNull();

    model.expand(1);

    expect(model.rows()).toHaveLength(4);
  });
});

describe('treeKeyAction', () => {
  const model = new TreeModel();

  model.setRoots([{ node: 1, name: 'D:\\' }, { node: 2, name: 'E:\\' }]);
  model.expand(1);
  model.markLoading(1);
  model.addPage(syntheticPage(1, 0, 2, 5), model.generation);

  const rows = model.rows();

  it('moves down and up over entries, skipping the "more" row', () => {
    expect(keys(rows)).toEqual(['n1', 'n10000001', 'n10000002', 'm1', 'n2']);
    expect(treeKeyAction(rows, 0, 'ArrowDown')).toEqual({ type: 'focus', index: 1 });
    expect(treeKeyAction(rows, 2, 'ArrowDown')).toEqual({ type: 'focus', index: 4 });
    expect(treeKeyAction(rows, 4, 'ArrowUp')).toEqual({ type: 'focus', index: 2 });
    expect(treeKeyAction(rows, 0, 'ArrowUp')).toBeNull();
  });

  it('jumps with Home and End', () => {
    expect(treeKeyAction(rows, 2, 'Home')).toEqual({ type: 'focus', index: 0 });
    expect(treeKeyAction(rows, 0, 'End')).toEqual({ type: 'focus', index: 4 });
  });

  it('opens, enters, closes and leaves with Right, Left and Enter', () => {
    expect(treeKeyAction(rows, 4, 'ArrowRight')).toEqual({ type: 'expand', node: 2 });
    expect(treeKeyAction(rows, 0, 'ArrowRight')).toEqual({ type: 'focus', index: 1 });
    expect(treeKeyAction(rows, 0, 'ArrowLeft')).toEqual({ type: 'collapse', node: 1 });
    expect(treeKeyAction(rows, 2, 'ArrowLeft')).toEqual({ type: 'focus', index: 0 });
    expect(treeKeyAction(rows, 4, 'ArrowLeft')).toBeNull();
    expect(treeKeyAction(rows, 0, 'Enter')).toEqual({ type: 'toggle', node: 1 });
    expect(treeKeyAction(rows, 2, 'Enter')).toBeNull();
  });

  it('does nothing on a "more" row or an unknown key', () => {
    expect(treeKeyAction(rows, 3, 'ArrowDown')).toBeNull();
    expect(treeKeyAction(rows, 0, 'a')).toBeNull();
    expect(treeKeyAction(rows, -1, 'ArrowDown')).toBeNull();
  });
});
