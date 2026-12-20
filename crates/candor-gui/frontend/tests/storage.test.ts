import { flushPromises, type VueWrapper } from '@vue/test-utils';
import { afterEach, describe, expect, it } from 'vitest';

import StoragePage from '../src/pages/StoragePage.vue';
import type { EntryView, PageView } from '../src/views';
import { callsOf, mockCommands, mountWithLabels } from './fixtures';

/** Children of node 1: `total` synthetic entries, the first one a folder. */
function pageOf(args: Readonly<Record<string, unknown>>, total: number): PageView {
  const node = Number(args['node']);
  const offset = Number(args['offset']);
  const limit = Number(args['limit']);
  const count = Math.max(Math.min(limit, total - offset), 0);
  const entries: EntryView[] = Array.from({ length: count }, (_unused, position) => ({
    node: node * 100_000 + offset + position + 1,
    name: `entry-${offset + position}`,
    bytes: (total - offset - position) * 1024,
    hasChildren: offset + position === 0,
  }));

  return { node, totalChildren: total, offset, entries };
} // End of function pageOf.

/** Mounts the page and runs a scan of one root with `total` children. */
async function scanned(total: number): Promise<{ wrapper: VueWrapper; mocked: ReturnType<typeof mockCommands> }> {
  const mocked = mockCommands({
    scan_start: () => ({
      roots: [{ node: 1, name: 'D:\\CandorTestRoot' }],
      files: 2_000_000,
      folders: 1,
      limitations: ['Some folders could not be read.'],
    }),
    tree_page: (args) => pageOf(args, total),
  });
  const wrapper = await mountWithLabels(StoragePage);

  await wrapper.get('input[type="text"]').setValue('D:\\CandorTestRoot');
  await wrapper.get('form').trigger('submit');
  await flushPromises();

  return { wrapper, mocked };
} // End of function scanned.

/** The tree items currently drawn. */
function treeItems(): HTMLElement[] {
  return [...document.querySelectorAll<HTMLElement>('[role="treeitem"]')];
} // End of function treeItems.

/** Lets a few animation frames pass (scrolling to a row and focusing it take frames). */
async function settleFrames(): Promise<void> {
  for (let frame = 0; frame < 6; frame += 1) {
    await new Promise<void>((resolve) => {
      requestAnimationFrame(() => resolve());
    });
    await flushPromises();
  } // End of instruction for.
} // End of function settleFrames.

/** Presses a key on the focused tree item and waits for the page to settle. */
async function press(wrapper: VueWrapper, key: string): Promise<void> {
  const focused = document.activeElement as HTMLElement | null;

  focused?.dispatchEvent(new KeyboardEvent('keydown', { key, bubbles: true }));
  await flushPromises();
  await wrapper.vm.$nextTick();
  await settleFrames();
} // End of function press.

describe('StoragePage', () => {
  afterEach(() => {
    document.body.innerHTML = '';
  });

  it('scans the typed root and shows it as a labelled tree', async () => {
    const { wrapper, mocked } = await scanned(3);

    expect(callsOf(mocked, 'scan_start')).toEqual([{ root: 'D:\\CandorTestRoot' }]);
    expect(wrapper.get('[role="tree"]').attributes('aria-label')).toBe('Folders and files');
    expect(wrapper.text()).toContain('Some folders could not be read.');

    const root = treeItems()[0];

    expect(root?.getAttribute('aria-level')).toBe('1');
    expect(root?.getAttribute('aria-expanded')).toBe('false');
    expect(root?.getAttribute('tabindex')).toBe('0');
    expect(root?.getAttribute('aria-label')).toBe('D:\\CandorTestRoot');
  });

  it('opens a folder with the keyboard and asks for its children in pages of 200', async () => {
    const { wrapper, mocked } = await scanned(3);

    treeItems()[0]?.focus();
    await press(wrapper, 'Enter');

    expect(callsOf(mocked, 'tree_page')).toEqual([{ node: 1, offset: 0, limit: 200, sort: 'size-descending' }]);
    expect(treeItems()).toHaveLength(4);
    expect(treeItems()[0]?.getAttribute('aria-expanded')).toBe('true');
    expect(treeItems()[1]?.getAttribute('aria-level')).toBe('2');
    expect(treeItems()[1]?.getAttribute('aria-setsize')).toBe('3');
    expect(treeItems()[1]?.getAttribute('aria-posinset')).toBe('1');
    expect(treeItems()[1]?.getAttribute('aria-label')).toMatch(/^entry-0, 3.00 KiB$/u);
  });

  it('moves focus with the arrow keys, Home and End', async () => {
    const { wrapper } = await scanned(3);

    treeItems()[0]?.focus();
    await press(wrapper, 'ArrowRight');
    await press(wrapper, 'ArrowRight');

    expect(document.activeElement).toBe(treeItems()[1]);

    await press(wrapper, 'ArrowDown');

    expect(document.activeElement).toBe(treeItems()[2]);
    expect(treeItems()[2]?.getAttribute('aria-selected')).toBe('true');
    expect(treeItems()[2]?.getAttribute('tabindex')).toBe('0');
    expect(treeItems()[0]?.getAttribute('tabindex')).toBe('-1');

    await press(wrapper, 'End');

    expect(document.activeElement).toBe(treeItems()[3]);

    await press(wrapper, 'Home');

    expect(document.activeElement).toBe(treeItems()[0]);

    await press(wrapper, 'ArrowDown');
    await press(wrapper, 'ArrowLeft');

    expect(document.activeElement).toBe(treeItems()[0]);

    await press(wrapper, 'ArrowLeft');

    expect(treeItems()).toHaveLength(1);
    expect(treeItems()[0]?.getAttribute('aria-expanded')).toBe('false');
  });

  it('asks for the next page when the "more" row is drawn, never counting it as an item', async () => {
    const { wrapper, mocked } = await scanned(2_000_000);

    treeItems()[0]?.focus();
    await press(wrapper, 'Enter');

    const requests = callsOf(mocked, 'tree_page');

    expect(requests[0]).toEqual({ node: 1, offset: 0, limit: 200, sort: 'size-descending' });
    expect(treeItems().every((item) => item.getAttribute('aria-setsize') !== '0')).toBe(true);
    expect(document.querySelectorAll('[role="treeitem"][data-more]')).toHaveLength(0);

    await press(wrapper, 'End');

    const offsets = callsOf(mocked, 'tree_page').map((request) => request['offset']);

    expect(document.activeElement?.getAttribute('aria-posinset')).toBe('200');
    expect(offsets).toEqual([0, 200]);
    expect(treeItems().length).toBeLessThan(120);
  });

  it('toggles the order and asks again for the open folders by name', async () => {
    const { wrapper, mocked } = await scanned(3);
    const toggle = wrapper.get('button.sort-toggle');

    expect(toggle.attributes('aria-pressed')).toBe('false');

    treeItems()[0]?.focus();
    await press(wrapper, 'Enter');
    await toggle.trigger('click');
    await flushPromises();

    expect(toggle.attributes('aria-pressed')).toBe('true');
    expect(callsOf(mocked, 'tree_page').at(-1)).toEqual({ node: 1, offset: 0, limit: 200, sort: 'name-ascending' });
    expect(treeItems()).toHaveLength(4);
  });

  it('asks once for a page that fails, shows why, and asks again only after closing and opening', async () => {
    const mocked = mockCommands({
      scan_start: () => ({ roots: [{ node: 1, name: 'D:\\CandorTestRoot' }], files: 1, folders: 1, limitations: [] }),
      tree_page: () => {
        throw { messageId: 'gui-error-page', text: 'That folder is not part of the current scan.' };
      },
    });
    const wrapper = await mountWithLabels(StoragePage);

    await wrapper.get('input[type="text"]').setValue('D:\\CandorTestRoot');
    await wrapper.get('form').trigger('submit');
    await flushPromises();
    treeItems()[0]?.focus();
    await press(wrapper, 'Enter');
    await settleFrames();

    expect(callsOf(mocked, 'tree_page')).toHaveLength(1);
    expect(wrapper.get('.tree-view [role="alert"]').text()).toBe('That folder is not part of the current scan.');

    await press(wrapper, 'Enter');
    await press(wrapper, 'Enter');

    expect(callsOf(mocked, 'tree_page')).toHaveLength(2);
  });

  it('shows the rendered error of a failed scan in the alert region', async () => {
    mockCommands({
      scan_start: () => {
        throw { messageId: 'core-error-not-found', text: 'The folder D:\\Missing does not exist.' };
      },
    });

    const wrapper = await mountWithLabels(StoragePage);

    await wrapper.get('input[type="text"]').setValue('D:\\Missing');
    await wrapper.get('form').trigger('submit');
    await flushPromises();

    expect(wrapper.get('[role="alert"]').text()).toBe('The folder D:\\Missing does not exist.');
    expect(wrapper.find('[role="tree"]').exists()).toBe(false);
  });
});
