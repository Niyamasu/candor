import { flushPromises } from '@vue/test-utils';
import { afterEach, describe, expect, it, vi } from 'vitest';

import AboutPage from '../src/pages/AboutPage.vue';
import RecoverPage from '../src/pages/RecoverPage.vue';
import ReportsPage from '../src/pages/ReportsPage.vue';
import UndoPage from '../src/pages/UndoPage.vue';
import { createSessionRecord } from '../src/session';
import { PLAN, callsOf, mockCommands, mountWithLabels } from './fixtures';

afterEach(() => {
  document.body.innerHTML = '';
});

describe('UndoPage', () => {
  const entries = [
    {
      entryId: 'e1',
      originalPath: 'D:\\CandorTestRoot\\a.tmp',
      bytes: 10,
      removedAt: '2026-12-20 10:00',
      location: 'Quarantine',
    },
    {
      entryId: 'e2',
      originalPath: 'D:\\CandorTestRoot\\b.tmp',
      bytes: 20,
      removedAt: '2026-12-20 10:01',
      location: 'Recycle Bin',
    },
  ];

  it('lists quarantined items with nothing selected and restores only the checked ones', async () => {
    const mocked = mockCommands({
      undo_list: () => entries,
      undo_restore: () => ({ restored: 1, failed: [] }),
    });
    const wrapper = await mountWithLabels(UndoPage);
    const boxes = wrapper.findAll<HTMLInputElement>('input[type="checkbox"]');
    const restore = wrapper.findAll('button').find((button) => button.text() === 'Restore the selected items');

    expect(boxes.map((box) => box.element.checked)).toEqual([false, false]);
    expect(boxes[1]?.attributes('aria-label')).toBe('D:\\CandorTestRoot\\b.tmp');
    expect(restore?.attributes('disabled')).toBeDefined();

    await boxes[1]?.trigger('change');
    await restore?.trigger('click');
    await flushPromises();

    expect(callsOf(mocked, 'undo_restore')).toEqual([{ entryIds: ['e2'] }]);
    expect(callsOf(mocked, 'undo_list')).toHaveLength(2);
    expect(callsOf(mocked, 'recover_list')).toHaveLength(0);
    expect(wrapper.text()).toContain('Restored');
  });

  it('shows the empty text when nothing can be restored', async () => {
    mockCommands({ undo_list: () => [] });

    const wrapper = await mountWithLabels(UndoPage);

    expect(wrapper.text()).toContain('Nothing to show.');
    expect(wrapper.find('table').exists()).toBe(false);
  });
});

describe('RecoverPage', () => {
  it('searches one drive read-only, dry-runs, then recovers exactly the dry run', async () => {
    const mocked = mockCommands({
      recover_list: () => [
        { id: 'r1', name: 'photo.jpg', bytes: 4096, detail: 'Intact' },
        { id: 'r2', name: 'notes.txt', bytes: 12, detail: 'Partly overwritten' },
      ],
      recover_files: (args) =>
        args['dryRun'] === true
          ? { dryRun: true, planHash: 'hash-r', planned: ['Would be written as E:\\Recovered\\photo.jpg.'], recovered: 0, failed: [] }
          : { dryRun: false, planHash: '', planned: [], recovered: 1, failed: ['notes.txt: refused on the source drive'] },
    });
    const wrapper = await mountWithLabels(RecoverPage);
    const forms = (): ReturnType<typeof wrapper.findAll> => wrapper.findAll('form');

    await wrapper.get('input[type="text"]').setValue(' D: ');
    await forms()[0]?.trigger('submit');
    await flushPromises();

    expect(callsOf(mocked, 'recover_list')).toEqual([{ volume: 'D:' }]);

    const boxes = wrapper.findAll<HTMLInputElement>('input[type="checkbox"]');
    const recover = wrapper.findAll('button').find((button) => button.text() === 'Recover the selected files');

    expect(boxes.map((box) => box.element.checked)).toEqual([false, false]);
    expect(recover?.attributes('disabled')).toBeDefined();

    await boxes[0]?.trigger('change');
    await wrapper.findAll('input[type="text"]')[1]?.setValue('E:\\Recovered');
    await forms()[1]?.trigger('submit');
    await flushPromises();

    // No dry run yet: the submit does nothing and the recover button stays disabled.
    expect(callsOf(mocked, 'recover_files')).toHaveLength(0);
    expect(recover?.attributes('disabled')).toBeDefined();

    const dryRun = wrapper.findAll('button').find((button) => button.text() === 'Dry run');

    await dryRun?.trigger('click');
    await flushPromises();

    expect(wrapper.text()).toContain('Would be written as E:\\Recovered\\photo.jpg.');
    expect(callsOf(mocked, 'recover_files')).toEqual([
      { ids: ['r1'], destination: 'E:\\Recovered', dryRun: true, planHash: null },
    ]);

    // Changing the selection makes the dry run stale.
    await boxes[1]?.trigger('change');
    await forms()[1]?.trigger('submit');
    await flushPromises();

    expect(callsOf(mocked, 'recover_files')).toHaveLength(1);

    await boxes[1]?.trigger('change');
    await forms()[1]?.trigger('submit');
    await flushPromises();

    expect(callsOf(mocked, 'recover_files').at(-1)).toEqual({
      ids: ['r1'],
      destination: 'E:\\Recovered',
      dryRun: false,
      planHash: 'hash-r',
    });
    expect(callsOf(mocked, 'undo_list')).toHaveLength(0);
    expect(wrapper.text()).toContain('notes.txt: refused on the source drive');
  });
});

describe('ReportsPage', () => {
  it('shows the last plan and cleaning, the trends, and saves the HTML report as a file without an iframe', async () => {
    const session = createSessionRecord();
    const created: Blob[] = [];
    const createUrl = vi.spyOn(URL, 'createObjectURL').mockImplementation((blob: Blob | MediaSource): string => {
      created.push(blob as Blob);

      return 'blob:candor/report';
    });
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => undefined);

    session.lastPlan.value = PLAN;
    session.lastExecution.value = { dryRun: false, done: 2, freedBytes: 6144, skipped: [] };

    const mocked = mockCommands({
      type_trends: () => [
        {
          extension: '.log',
          points: [
            { finishedAt: '2026-12-01', bytes: 1024 },
            { finishedAt: '2026-12-20', bytes: 3072 },
          ],
        },
        { extension: '.tmp', points: [] },
      ],
      report_html: () => '<!doctype html><title>Candor report</title>',
    });
    const wrapper = await mountWithLabels(ReportsPage, session);

    expect(callsOf(mocked, 'type_trends')).toEqual([{ top: 10 }]);
    expect(wrapper.findAll('.plan-items tbody tr')).toHaveLength(3);
    expect(wrapper.find('.plan-items input').exists()).toBe(false);
    expect(wrapper.text()).toMatch(/6[.,]00 KiB/u);

    const trendRows = wrapper.findAll('.trends tbody tr');

    expect(trendRows).toHaveLength(1);
    expect(trendRows[0]?.text()).toMatch(/\.log.*1[.,]00 KiB.*3[.,]00 KiB.*\+2[.,]00 KiB/u);

    const save = wrapper.findAll('button').find((button) => button.text() === 'Save the plan as an HTML report');

    await save?.trigger('click');
    await flushPromises();

    expect(callsOf(mocked, 'report_html')).toEqual([{ kind: 'plan' }]);
    expect(createUrl).toHaveBeenCalledTimes(1);
    expect(created[0]?.type).toBe('text/html;charset=utf-8');
    expect(click).toHaveBeenCalledTimes(1);
    expect(document.querySelector('iframe')).toBeNull();
  });

  it('cannot save a report before a plan exists', async () => {
    mockCommands({ type_trends: () => [] });

    const wrapper = await mountWithLabels(ReportsPage);
    const buttons = wrapper.findAll('button');

    expect(buttons.every((button) => button.attributes('disabled') !== undefined)).toBe(true);
    expect(wrapper.text()).toContain('Nothing to show.');
  });
});

describe('AboutPage', () => {
  it('shows the version, data folder and mode, says it never updates, and calls nothing else', async () => {
    const mocked = mockCommands({
      app_info: () => ({ version: '0.5.0', dataDir: 'D:\\Candor\\data', portable: true }),
    });
    const wrapper = await mountWithLabels(AboutPage);

    expect(wrapper.get('.version').text()).toBe('0.5.0');
    expect(wrapper.get('.data-dir').text()).toBe('D:\\Candor\\data');
    expect(wrapper.text()).toContain('Portable');
    expect(wrapper.get('.no-updates').text()).toContain('never checks for updates');
    expect(mocked.mock.calls.map((call: unknown[]) => call[0])).toEqual(['app_info']);
  });
});
