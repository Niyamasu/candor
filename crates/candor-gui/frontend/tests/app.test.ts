import { flushPromises, mount, type VueWrapper } from '@vue/test-utils';
import { afterEach, describe, expect, it } from 'vitest';

import indexHtml from '../index.html?raw';
import App from '../src/App.vue';
import styles from '../src/styles.css?raw';
import { LABELS, callsOf, mockCommands } from './fixtures';

/** Mounts the whole app with ui_text answering the fixture labels. */
async function mountApp(): Promise<VueWrapper> {
  const host = document.createElement('div');

  document.body.appendChild(host);

  const wrapper = mount(App, { attachTo: host });

  await flushPromises();

  return wrapper;
} // End of function mountApp.

/** The names of the elements a screen reader would announce for each control. */
function accessibleNames(root: Element): Array<{ tag: string; name: string }> {
  const controls = [...root.querySelectorAll('button, input, [role="tab"], [role="treeitem"]')];

  return controls.map((control) => {
    const labelledBy = control.getAttribute('aria-labelledby');
    const byId = labelledBy === null ? '' : (document.getElementById(labelledBy)?.textContent ?? '');
    const byFor = control.id === '' ? '' : (document.querySelector(`label[for="${control.id}"]`)?.textContent ?? '');
    const byWrap = control.closest('label')?.textContent ?? '';
    const name = [control.getAttribute('aria-label') ?? '', byId, byFor, byWrap, control.textContent ?? '']
      .join(' ')
      .trim();

    return { tag: `${control.tagName.toLowerCase()}#${control.id}`, name };
  }); // End of callback map.
} // End of function accessibleNames.

describe('App', () => {
  let wrapper: VueWrapper | null = null;

  afterEach(() => {
    wrapper?.unmount();
    wrapper = null;
    document.body.innerHTML = '';
  });

  it('labels the tab list from ui_text, with Undo and Recover as separate tabs', async () => {
    mockCommands({ ui_text: () => ({ ...LABELS }) });
    wrapper = await mountApp();

    const tabs = wrapper.findAll('[role="tab"]');

    expect(wrapper.get('[role="tablist"]').attributes('aria-label')).toBe('Sections');
    expect(tabs.map((tab) => tab.text())).toEqual([
      'Storage',
      'Cleaning',
      'Undo',
      'Recover',
      'Reports',
      'Schedule',
      'Privacy',
      'About',
    ]);
    expect(document.title).toBe('Candor');
  });

  it('moves between tabs with the arrow keys, Home and End, and focuses the new tab', async () => {
    mockCommands({
      ui_text: () => ({ ...LABELS }),
      undo_list: () => [],
      privacy_items: () => [],
      app_info: () => ({ version: '0.1.0', dataDir: 'D:\\CandorData', portable: true }),
    });
    wrapper = await mountApp();

    const tabs = (): HTMLElement[] => [...document.querySelectorAll<HTMLElement>('[role="tab"]')];

    tabs()[0]?.focus();
    await wrapper.findAll('[role="tab"]')[0]?.trigger('keydown', { key: 'ArrowRight' });
    await flushPromises();

    expect(document.activeElement).toBe(tabs()[1]);
    expect(tabs()[1]?.getAttribute('aria-selected')).toBe('true');
    expect(tabs()[1]?.getAttribute('tabindex')).toBe('0');
    expect(tabs()[0]?.getAttribute('tabindex')).toBe('-1');

    await wrapper.findAll('[role="tab"]')[1]?.trigger('keydown', { key: 'End' });
    await flushPromises();

    expect(document.activeElement).toBe(tabs()[7]);

    await wrapper.findAll('[role="tab"]')[7]?.trigger('keydown', { key: 'ArrowRight' });
    await flushPromises();

    expect(document.activeElement).toBe(tabs()[0]);

    await wrapper.findAll('[role="tab"]')[0]?.trigger('keydown', { key: 'ArrowLeft' });
    await flushPromises();

    expect(document.activeElement).toBe(tabs()[7]);

    await wrapper.findAll('[role="tab"]')[7]?.trigger('keydown', { key: 'Home' });
    await flushPromises();

    expect(document.activeElement).toBe(tabs()[0]);
  });

  it('shows Undo and Recover as separate pages calling separate commands', async () => {
    const mocked = mockCommands({ ui_text: () => ({ ...LABELS }), undo_list: () => [] });

    wrapper = await mountApp();
    await wrapper.findAll('[role="tab"]')[2]?.trigger('click');
    await flushPromises();

    const panel = wrapper.get('[role="tabpanel"]');

    expect(panel.attributes('aria-labelledby')).toBe(wrapper.findAll('[role="tab"]')[2]?.attributes('id'));
    expect(panel.find('.undo-page').exists()).toBe(true);
    expect(panel.find('.recover-page').exists()).toBe(false);
    expect(callsOf(mocked, 'undo_list')).toHaveLength(1);

    await wrapper.findAll('[role="tab"]')[3]?.trigger('click');
    await flushPromises();

    expect(wrapper.find('.recover-page').exists()).toBe(true);
    expect(wrapper.find('.undo-page').exists()).toBe(false);
    expect(callsOf(mocked, 'recover_list')).toHaveLength(0);
    expect(wrapper.text()).not.toContain('Restore the selected items');
  });

  it('gives every control on every page an accessible name', async () => {
    mockCommands({
      ui_text: () => ({ ...LABELS }),
      undo_list: () => [],
      type_trends: () => [],
      schedule_get: () => ({ scanProfile: 'default', cleanEnabled: false, cleanRules: [] }),
      privacy_items: () => [],
      app_info: () => ({ version: '0.1.0', dataDir: 'D:\\CandorData', portable: false }),
    });
    wrapper = await mountApp();

    const unnamed: string[] = [];

    for (let index = 0; index < 8; index += 1) {
      await wrapper.findAll('[role="tab"]')[index]?.trigger('click');
      await flushPromises();

      for (const control of accessibleNames(document.body)) {
        if (control.name === '') {
          unnamed.push(`${index}: ${control.tag}`);
        } // End of instruction if.
      } // End of instruction for.
    } // End of instruction for.

    expect(unnamed).toEqual([]);
    expect(document.querySelectorAll('[role="status"][aria-live="polite"]').length).toBeGreaterThan(0);
    expect(document.querySelectorAll('[role="alert"]').length).toBeGreaterThan(0);
  });

  it('announces a failed ui_text through the alert region without English runtime text', async () => {
    mockCommands({
      ui_text: () => {
        throw new Error('IPC failure');
      },
    });
    wrapper = await mountApp();

    expect(wrapper.get('[role="alert"]').text()).toBe('gui-error-unavailable');
    expect(wrapper.text()).not.toContain('IPC failure');
  });

  it('follows the system theme, shows focus and loads nothing external', () => {
    expect(styles).toContain('@media (prefers-color-scheme: dark)');
    expect(styles).toContain('color-scheme: light dark');
    expect(styles).toContain(':focus-visible');
    expect(styles).not.toMatch(/url\(|@import|@font-face/u);
    expect(indexHtml).not.toMatch(/https?:|\/\/[a-z]/iu);
  });
});
