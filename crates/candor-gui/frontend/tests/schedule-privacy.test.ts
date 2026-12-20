import { flushPromises } from '@vue/test-utils';
import { afterEach, describe, expect, it } from 'vitest';

import PrivacyPage from '../src/pages/PrivacyPage.vue';
import SchedulePage from '../src/pages/SchedulePage.vue';
import type { PrivacyItemView, ScheduleView } from '../src/views';
import { PLAN, callsOf, mockCommands, mountWithLabels } from './fixtures';

afterEach(() => {
  document.body.innerHTML = '';
});

const DEFAULT_SCHEDULE: ScheduleView = { scanProfile: 'default', cleanEnabled: false, cleanRules: [], scan: null, clean: null };

describe('SchedulePage', () => {
  it('starts with scheduled cleaning off and its rule field hidden', async () => {
    mockCommands({ schedule_get: () => DEFAULT_SCHEDULE });

    const wrapper = await mountWithLabels(SchedulePage);
    const toggle = wrapper.get<HTMLInputElement>('input.clean-toggle');

    expect(toggle.element.checked).toBe(false);
    expect(wrapper.text()).toContain('Only Safe rules are allowed.');
    expect(wrapper.text()).not.toContain('Safe rule ids');
  });

  it('saves a report-only scan and no cleaning while the toggle is off', async () => {
    const mocked = mockCommands({
      schedule_get: () => DEFAULT_SCHEDULE,
      schedule_set: (args) => args['schedule'],
    });
    const wrapper = await mountWithLabels(SchedulePage);
    const daily = wrapper.findAll<HTMLInputElement>('input[type="radio"]').find((radio) => radio.element.value === 'daily');

    await daily?.trigger('change');
    await wrapper.get('form').trigger('submit');
    await flushPromises();

    expect(callsOf(mocked, 'schedule_set')).toEqual([
      {
        schedule: {
          scan: { kind: 'daily', days: [], hour: 12, minute: 0 },
          scanProfile: 'default',
          cleanEnabled: false,
          cleanRules: [],
          clean: null,
        },
      },
    ]);
  });

  it('sends the typed Safe rules once cleaning is turned on, and shows a refusal', async () => {
    const mocked = mockCommands({
      schedule_get: () => DEFAULT_SCHEDULE,
      schedule_set: () => {
        throw { messageId: 'schedule-error-not-safe', text: 'The rule "browser-cache" is not a Safe rule.' };
      },
    });
    const wrapper = await mountWithLabels(SchedulePage);

    await wrapper.get('input.clean-toggle').setValue(true);

    const ruleField = wrapper.findAll<HTMLInputElement>('input[type="text"]').at(-1);

    await ruleField?.setValue('temp-files browser-cache');
    await wrapper.get('form').trigger('submit');
    await flushPromises();

    const sent = callsOf(mocked, 'schedule_set')[0]?.['schedule'] as ScheduleView | undefined;

    expect(sent?.cleanEnabled).toBe(true);
    expect(sent?.cleanRules).toEqual(['temp-files', 'browser-cache']);
    expect(sent?.clean).toEqual({ kind: 'weekly', days: [], hour: 12, minute: 0 });
    expect(wrapper.get('[role="alert"]').text()).toBe('The rule "browser-cache" is not a Safe rule.');
  });
});

describe('PrivacyPage', () => {
  const items: PrivacyItemView[] = [
    {
      id: 'chrome-default-history',
      label: 'Chrome (Default): browsing history',
      loss: 'You lose the list of sites you visited and their suggestions in the address bar.',
      notes: ['Close Chrome first for the native route.'],
      routes: ['browser-page', 'native-whole-file'],
      selected: true,
    },
    {
      id: 'recent-lists',
      label: 'Windows recent items',
      loss: 'You lose the recent files lists of File Explorer and Start.',
      notes: [],
      routes: ['os-mechanism'],
      selected: false,
    },
  ];

  it('selects nothing, even when a view says selected', async () => {
    mockCommands({ privacy_items: () => items });

    const wrapper = await mountWithLabels(PrivacyPage);
    const includes = wrapper.findAll<HTMLInputElement>('input.include');

    expect(includes).toHaveLength(2);
    expect(includes.map((box) => box.element.checked)).toEqual([false, false]);
    expect(wrapper.get('button.build-plan').attributes('disabled')).toBeDefined();
  });

  it('states what is lost before any route, with the browser page as the default action', async () => {
    mockCommands({ privacy_items: () => items });

    const wrapper = await mountWithLabels(PrivacyPage);
    const first = wrapper.findAll('.privacy-item')[0];
    const html = first?.html() ?? '';
    const lossAt = html.indexOf('You lose the list of sites');
    const pageButtonAt = html.indexOf('open-browser-page');
    const includeAt = html.indexOf('include');
    const routeButtons = first?.findAll('.routes button') ?? [];

    expect(lossAt).toBeGreaterThan(0);
    expect(lossAt).toBeLessThan(pageButtonAt);
    expect(pageButtonAt).toBeLessThan(includeAt);
    expect(routeButtons[0]?.classes()).toContain('primary');
    expect(routeButtons[0]?.text()).toBe("Open the browser's own clear-data page");
    expect(wrapper.findAll('.privacy-item')[1]?.find('.open-browser-page').exists()).toBe(false);
    expect(first?.attributes('aria-labelledby')).toBe(first?.get('h3').attributes('id'));
  });

  it("opens the browser's page and builds a native plan only for the chosen items", async () => {
    const mocked = mockCommands({
      privacy_items: () => items,
      privacy_open_page: () => null,
      privacy_plan: () => PLAN,
    });
    const wrapper = await mountWithLabels(PrivacyPage);

    await wrapper.get('button.open-browser-page').trigger('click');
    await flushPromises();

    expect(callsOf(mocked, 'privacy_open_page')).toEqual([{ itemId: 'chrome-default-history' }]);
    expect(callsOf(mocked, 'privacy_plan')).toHaveLength(0);

    await wrapper.findAll('input.include')[1]?.trigger('change');
    await wrapper.get('button.build-plan').trigger('click');
    await flushPromises();

    expect(callsOf(mocked, 'privacy_plan')).toEqual([{ itemIds: ['recent-lists'] }]);
    expect(wrapper.find('.plan-review').exists()).toBe(true);
    expect(wrapper.get('button.execute').attributes('disabled')).toBeDefined();
  });
});
