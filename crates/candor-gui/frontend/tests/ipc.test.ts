import { describe, expect, it } from 'vitest';

import libSource from '../../src/lib.rs?raw';
import {
  appInfo,
  COMMANDS,
  FALLBACK_ERROR_ID,
  planBuild,
  planExecute,
  privacyItems,
  privacyOpenPage,
  privacyPlan,
  recoverFiles,
  recoverList,
  reportHtml,
  scanStart,
  scheduleGet,
  scheduleSet,
  treePage,
  typeTrends,
  uiText,
  undoList,
  undoRestore,
} from '../src/ipc';
import type { ScheduleView } from '../src/views';
import { callsOf, mockCommands } from './fixtures';

/** The command names of `candor_gui::COMMANDS` in src/lib.rs. */
function rustCommands(source: string): string[] {
  const block = /pub const COMMANDS: &\[&str\] = &\[([^\]]*)\]/u.exec(source)?.[1] ?? '';

  return [...block.matchAll(/"([a-z_]+)"/gu)].map((match) => match[1] ?? '');
} // End of function rustCommands.

describe('ipc', () => {
  it('knows exactly the commands of candor_gui::COMMANDS, in order', () => {
    const rust = rustCommands(libSource);

    expect(rust.length).toBeGreaterThan(0);
    expect([...COMMANDS]).toEqual(rust);
  });

  it('sends each command with camelCase arguments', async () => {
    const schedule: ScheduleView = { scanProfile: 'default', cleanEnabled: false, cleanRules: [], scan: null, clean: null };
    const mocked = mockCommands(
      Object.fromEntries(COMMANDS.map((command) => [command, () => null])),
    );

    await uiText();
    await appInfo();
    await scanStart('D:\\CandorTestRoot');
    await treePage({ node: 7, offset: 200, limit: 200, sort: 'name-ascending' });
    await planBuild(['temp-files']);
    await planExecute({ planId: 'p', planHash: 'h', selected: [0, 2], dryRun: true });
    await undoList();
    await undoRestore(['e1']);
    await recoverList('D:');
    await recoverFiles(['r1'], 'E:\\Recovered', true, null);
    await reportHtml('plan');
    await typeTrends(10);
    await scheduleGet();
    await scheduleSet(schedule);
    await privacyItems();
    await privacyOpenPage('chrome-history');
    await privacyPlan(['chrome-history']);

    const sent = mocked.mock.calls.map((call: unknown[]) => call[0]);

    expect(sent).toEqual([...COMMANDS]);
    expect(callsOf(mocked, 'scan_start')).toEqual([{ root: 'D:\\CandorTestRoot' }]);
    expect(callsOf(mocked, 'tree_page')).toEqual([{ node: 7, offset: 200, limit: 200, sort: 'name-ascending' }]);
    expect(callsOf(mocked, 'plan_build')).toEqual([{ ruleIds: ['temp-files'] }]);
    expect(callsOf(mocked, 'plan_execute')).toEqual([{ planId: 'p', planHash: 'h', selected: [0, 2], dryRun: true }]);
    expect(callsOf(mocked, 'undo_restore')).toEqual([{ entryIds: ['e1'] }]);
    expect(callsOf(mocked, 'recover_list')).toEqual([{ volume: 'D:' }]);
    expect(callsOf(mocked, 'recover_files')).toEqual([
      { ids: ['r1'], destination: 'E:\\Recovered', dryRun: true, planHash: null },
    ]);
    expect(callsOf(mocked, 'report_html')).toEqual([{ kind: 'plan' }]);
    expect(callsOf(mocked, 'type_trends')).toEqual([{ top: 10 }]);
    expect(callsOf(mocked, 'schedule_set')).toEqual([{ schedule }]);
    expect(callsOf(mocked, 'privacy_open_page')).toEqual([{ itemId: 'chrome-history' }]);
    expect(callsOf(mocked, 'privacy_plan')).toEqual([{ itemIds: ['chrome-history'] }]);
  });

  it('passes a GuiError rejection through unchanged', async () => {
    const error = { messageId: 'gui-error-no-scan', text: 'Scan a folder first.' };

    mockCommands({
      tree_page: () => {
        throw error;
      },
    });

    await expect(treePage({ node: 1, offset: 0, limit: 200, sort: 'size-descending' })).rejects.toEqual(error);
  });

  it('turns any other rejection into the fallback id with no English text', async () => {
    mockCommands({
      app_info: () => {
        throw new Error('command app_info not allowed by ACL');
      },
    });

    await expect(appInfo()).rejects.toEqual({ messageId: FALLBACK_ERROR_ID, text: '' });
  });
});
