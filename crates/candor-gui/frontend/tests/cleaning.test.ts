import { flushPromises, type VueWrapper } from '@vue/test-utils';
import { afterEach, describe, expect, it } from 'vitest';

import CleaningPage from '../src/pages/CleaningPage.vue';
import { createSessionRecord } from '../src/session';
import type { AppInfoView, ExecutionView } from '../src/views';
import { PLAN, callsOf, mockCommands, mountWithLabels } from './fixtures';

const APP_INFO: AppInfoView = {
  version: '0.1.0',
  dataDir: 'D:\\CandorData',
  portable: true,
  rules: [
    { id: 'win.user-temp', title: 'Temporary files', risk: 'safe' },
    { id: 'downloads.old', title: 'Old downloads', risk: 'review' },
  ],
};

const DRY_RUN: ExecutionView = { dryRun: true, done: 1, freedBytes: null, skipped: [] };
const REAL_RUN: ExecutionView = {
  dryRun: false,
  done: 1,
  freedBytes: 2048,
  skipped: [{ path: 'D:\\CandorTestRoot\\temp\\open.tmp', reason: 'The file is in use.' }],
};

/** Mounts the page and builds the fixture plan. */
async function withPlan(): Promise<{ wrapper: VueWrapper; mocked: ReturnType<typeof mockCommands> }> {
  const mocked = mockCommands({
    app_info: () => APP_INFO,
    plan_build: () => PLAN,
    plan_execute: (args) => (args['dryRun'] === true ? DRY_RUN : REAL_RUN),
  });
  const wrapper = await mountWithLabels(CleaningPage);

  await wrapper.get('form').trigger('submit');
  await flushPromises();

  return { wrapper, mocked };
} // End of function withPlan.

/** The plan's checkboxes, in item order. */
function checkboxes(wrapper: VueWrapper): HTMLInputElement[] {
  return wrapper.findAll<HTMLInputElement>('.plan-items input[type="checkbox"]').map((box) => box.element);
} // End of function checkboxes.

describe('CleaningPage', () => {
  afterEach(() => {
    document.body.innerHTML = '';
  });

  it('lists the built-in rules unticked and builds from the ticked ones, or all when none', async () => {
    const mocked = mockCommands({
      app_info: () => APP_INFO,
      plan_build: () => PLAN,
    });
    const wrapper = await mountWithLabels(CleaningPage);
    const ruleBoxes = wrapper.findAll<HTMLInputElement>('.rule-list input[type="checkbox"]');

    expect(ruleBoxes.map((box) => box.element.checked)).toEqual([false, false]);
    expect(wrapper.get('.rule-list').text()).toContain('Old downloads');
    expect(wrapper.get('.rule-list').text()).toContain('Review');

    await wrapper.get('form').trigger('submit');
    await ruleBoxes[1]?.trigger('change');
    await wrapper.get('form').trigger('submit');
    await flushPromises();

    expect(callsOf(mocked, 'plan_build')).toEqual([{ ruleIds: [] }, { ruleIds: ['downloads.old'] }]);
  });

  it('lists every item with size, reason, risk and warnings; Review starts unchecked', async () => {
    const { wrapper } = await withPlan();
    const rows = wrapper.findAll('.plan-items tbody tr');

    expect(rows).toHaveLength(3);
    expect(rows[1]?.text()).toContain('Cache file');
    expect(rows[1]?.text()).toContain('Review');
    expect(rows[1]?.text()).toMatch(/4[.,]00 KiB/u);
    expect(rows[1]?.text()).toContain('Deleting a synced file deletes it in the cloud too.');
    expect(checkboxes(wrapper).map((box) => box.checked)).toEqual([true, false, false]);
    expect(checkboxes(wrapper)[1]?.getAttribute('aria-label')).toBe('D:\\CandorTestRoot\\cache\\b.bin');
    expect(wrapper.text()).toContain('Quarantine on the same disk frees no space until it is purged.');
  });

  it('allows cleaning only after a dry run of exactly the current selection', async () => {
    const { wrapper, mocked } = await withPlan();
    const execute = wrapper.get('button.execute');

    expect(execute.attributes('disabled')).toBeDefined();
    expect(execute.attributes('aria-describedby')).toBe(wrapper.get('.hint').attributes('id'));

    await wrapper.get('button.dry-run').trigger('click');
    await flushPromises();

    expect(callsOf(mocked, 'plan_execute')).toEqual([{ planId: 'plan-1', planHash: 'hash-1', selected: [0], dryRun: true }]);
    expect(execute.attributes('disabled')).toBeUndefined();
    expect(wrapper.text()).toContain('Dry run result');

    await wrapper.findAll('.plan-items input[type="checkbox"]')[2]?.trigger('change');

    expect(execute.attributes('disabled')).toBeDefined();

    await wrapper.findAll('.plan-items input[type="checkbox"]')[2]?.trigger('change');

    expect(execute.attributes('disabled')).toBeUndefined();

    await execute.trigger('click');
    await flushPromises();

    expect(callsOf(mocked, 'plan_execute').at(-1)).toEqual({ planId: 'plan-1', planHash: 'hash-1', selected: [0], dryRun: false });
    expect(wrapper.text()).toContain('The file is in use.');
    expect(wrapper.text()).toMatch(/2[.,]00 KiB/u);
    expect(execute.attributes('disabled')).toBeDefined();
  });

  it('keeps the plan and the real run for the Reports page', async () => {
    const session = createSessionRecord();
    const mocked = mockCommands({
      app_info: () => APP_INFO,
      plan_build: () => PLAN,
      plan_execute: (args) => (args['dryRun'] === true ? DRY_RUN : REAL_RUN),
    });
    const wrapper = await mountWithLabels(CleaningPage, session);

    await wrapper.get('form').trigger('submit');
    await flushPromises();
    await wrapper.get('button.dry-run').trigger('click');
    await flushPromises();

    expect(session.lastPlan.value).toEqual(PLAN);
    expect(session.lastExecution.value).toBeNull();

    await wrapper.get('button.execute').trigger('click');
    await flushPromises();

    expect(session.lastExecution.value).toEqual(REAL_RUN);
    expect(callsOf(mocked, 'plan_execute')).toHaveLength(2);
  });

  it('refuses a dry run with nothing selected and shows a refused run in the alert region', async () => {
    const mocked = mockCommands({
      app_info: () => APP_INFO,
      plan_build: () => PLAN,
      plan_execute: () => {
        throw { messageId: 'gui-error-plan-hash', text: 'The plan changed; build it again.' };
      },
    });
    const wrapper = await mountWithLabels(CleaningPage);

    await wrapper.get('form').trigger('submit');
    await flushPromises();
    await wrapper.findAll('.plan-items input[type="checkbox"]')[0]?.trigger('change');

    expect(wrapper.get('button.dry-run').attributes('disabled')).toBeDefined();

    await wrapper.findAll('.plan-items input[type="checkbox"]')[0]?.trigger('change');
    await wrapper.get('button.dry-run').trigger('click');
    await flushPromises();

    expect(wrapper.get('.plan-review [role="alert"]').text()).toBe('The plan changed; build it again.');
    expect(wrapper.get('button.execute').attributes('disabled')).toBeDefined();
    expect(callsOf(mocked, 'plan_execute')).toHaveLength(1);
  });
});
