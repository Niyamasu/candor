/**
 * Shared test fixtures: the label table (the English text proposed for gui.ftl), a mocked
 * invoke that answers per command, and a mount helper that provides labels and a session.
 */
import { invoke } from '@tauri-apps/api/core';
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils';
import { vi, type Mock } from 'vitest';
import { ref, type Component } from 'vue';

import type { CommandName } from '../src/ipc';
import { LABELS_KEY, type LabelId } from '../src/labels';
import { createSessionRecord, SESSION_KEY, type SessionRecord } from '../src/session';
import type { PlanView } from '../src/views';

/** The English text of every label (test fixture; the app gets its text from ui_text). */
export const LABELS: Readonly<Record<LabelId, string>> = {
  'gui-app-title': 'Candor',
  'gui-nav-label': 'Sections',
  'gui-nav-storage': 'Storage',
  'gui-nav-cleaning': 'Cleaning',
  'gui-nav-undo': 'Undo',
  'gui-nav-recover': 'Recover',
  'gui-nav-reports': 'Reports',
  'gui-nav-schedule': 'Schedule',
  'gui-nav-privacy': 'Privacy',
  'gui-nav-about': 'About',
  'gui-action-scan': 'Scan',
  'gui-action-build-plan': 'Build the plan',
  'gui-action-dry-run': 'Dry run',
  'gui-action-execute': 'Clean the selected items',
  'gui-action-restore': 'Restore the selected items',
  'gui-action-recover': 'Recover the selected files',
  'gui-action-save': 'Save',
  'gui-action-open-browser-page': "Open the browser's own clear-data page",
  'gui-action-sort-name': 'Sort by name',
  'gui-action-refresh': 'Refresh',
  'gui-action-find-deleted': 'Look for deleted files',
  'gui-action-save-plan-report': 'Save the plan as an HTML report',
  'gui-action-save-execution-report': 'Save the cleaning as an HTML report',
  'gui-label-loading': 'Loading...',
  'gui-label-empty': 'Nothing to show.',
  'gui-label-size': 'Size',
  'gui-label-name': 'Name',
  'gui-label-reason': 'Reason',
  'gui-label-risk': 'Risk',
  'gui-label-root': 'Folder or drive to scan',
  'gui-label-tree': 'Folders and files',
  'gui-label-files': 'Files',
  'gui-label-folders': 'Folders',
  'gui-label-limitations': 'What this scan could not see',
  'gui-label-rule-list': 'Rules to use (none ticked uses every enabled rule)',
  'gui-label-plan': 'Cleaning plan',
  'gui-label-select': 'Select',
  'gui-label-path': 'Path',
  'gui-label-warnings': 'Warnings',
  'gui-label-notes': 'Notes',
  'gui-label-selected-size': 'Selected',
  'gui-label-dry-run-needed': 'Run a dry run of exactly this selection first.',
  'gui-label-dry-run-result': 'Dry run result',
  'gui-label-execution-result': 'Cleaning result',
  'gui-label-done': 'Items done',
  'gui-label-freed': 'Space freed',
  'gui-label-skipped': 'Skipped',
  'gui-risk-safe': 'Safe',
  'gui-risk-review': 'Review',
  'gui-risk-advanced': 'Advanced',
  'gui-label-undo-list': 'Items you can restore',
  'gui-label-original-path': 'Original path',
  'gui-label-removed-at': 'Removed',
  'gui-label-location': 'Where it is now',
  'gui-label-restored': 'Restored',
  'gui-label-failed': 'Failed',
  'gui-label-volume': 'Drive to search (for example D:)',
  'gui-label-recoverable': 'Files that can be recovered',
  'gui-label-detail': 'Detail',
  'gui-label-destination': 'Recover into (a folder on another drive)',
  'gui-label-recovered': 'Recovered',
  'gui-label-recover-dry-run-result': 'Recovery dry run: nothing was written',
  'gui-label-report-plan': 'Last plan',
  'gui-label-report-execution': 'Last cleaning',
  'gui-label-trends': 'File-type trends',
  'gui-label-extension': 'Type',
  'gui-label-first': 'First scan',
  'gui-label-latest': 'Latest scan',
  'gui-label-change': 'Change',
  'gui-label-scan-schedule': 'Scheduled scan (report only)',
  'gui-label-schedule-off': 'Off',
  'gui-label-daily': 'Daily',
  'gui-label-weekly': 'Weekly',
  'gui-label-days': 'Days',
  'gui-day-0': 'Sunday',
  'gui-day-1': 'Monday',
  'gui-day-2': 'Tuesday',
  'gui-day-3': 'Wednesday',
  'gui-day-4': 'Thursday',
  'gui-day-5': 'Friday',
  'gui-day-6': 'Saturday',
  'gui-label-hour': 'Hour',
  'gui-label-minute': 'Minute',
  'gui-label-scan-profile': 'Scan profile',
  'gui-label-clean-schedule': 'Scheduled cleaning plan',
  'gui-label-clean-enabled': 'Prepare a cleaning plan on a schedule',
  'gui-label-clean-hint':
    'Only Safe rules are allowed. The scheduled task only prepares a plan; nothing is cleaned until you confirm it.',
  'gui-label-clean-rules': 'Safe rule ids',
  'gui-label-loss': 'What you lose',
  'gui-label-include': 'Include in a removal plan',
  'gui-label-route-native': 'Candor can also remove the files that hold only this data, while the browser is closed.',
  'gui-label-route-os': 'Windows can also clear this list.',
  'gui-label-version': 'Version',
  'gui-label-data-folder': 'Data folder',
  'gui-label-mode': 'Mode',
  'gui-label-portable': 'Portable',
  'gui-label-installed': 'Installed',
  'gui-about-no-updates':
    'Candor never checks for updates and never connects to the network. To update, download a newer release yourself.',
  'gui-error-unavailable': 'This action is not available in this build.',
};

/** A handler of one mocked command. */
export type CommandHandler = (args: Readonly<Record<string, unknown>>) => unknown;

/** Handlers per command; a command without one rejects with `gui-error-unavailable`. */
export type CommandHandlers = Partial<Record<CommandName, CommandHandler>>;

/**
 * Makes invoke answer with the given handlers (a throwing handler rejects).
 *
 * @param handlers - The handlers.
 * @returns The mocked invoke, to inspect its calls.
 */
export function mockCommands(handlers: CommandHandlers): Mock {
  const mocked = vi.mocked(invoke) as unknown as Mock;

  mocked.mockImplementation(async (command: string, args?: Record<string, unknown>) => {
    const handler: CommandHandler | undefined = handlers[command as CommandName];

    if (handler === undefined) {
      throw { messageId: 'gui-error-unavailable', text: '' };
    } // End of instruction if.

    return handler(args ?? {});
  }); // End of mock implementation.

  return mocked;
} // End of function mockCommands.

/** The calls the mocked invoke received for one command (their argument objects). */
export function callsOf(mocked: Mock, command: CommandName): Array<Record<string, unknown>> {
  return mocked.mock.calls
    .filter((call: unknown[]) => call[0] === command)
    .map((call: unknown[]) => (call[1] ?? {}) as Record<string, unknown>);
} // End of function callsOf.

/**
 * Mounts a component with the fixture labels and a session record, attached to the document so
 * focus can be checked, then waits for its first commands to answer.
 *
 * @param component - The page or component.
 * @param session - The session record to provide (a new one by default).
 * @param props - Its props.
 */
export async function mountWithLabels(
  component: Component,
  session: SessionRecord = createSessionRecord(),
  props: Record<string, unknown> = {},
): Promise<VueWrapper> {
  const host = document.createElement('div');

  document.body.appendChild(host);

  const wrapper = mount(component, {
    attachTo: host,
    props,
    global: {
      provide: {
        [LABELS_KEY as symbol]: ref({ ...LABELS }),
        [SESSION_KEY as symbol]: session,
      },
    },
  });

  await flushPromises();

  return wrapper;
} // End of function mountWithLabels.

/** A plan with a Safe item, a Review item the view wrongly marks selected, and an Advanced one. */
export const PLAN: PlanView = {
  planId: 'plan-1',
  planHash: 'hash-1',
  items: [
    {
      index: 0,
      path: 'D:\\CandorTestRoot\\temp\\a.tmp',
      bytes: 2048,
      reason: 'Temporary file older than 7 days',
      risk: 'safe',
      selected: true,
      warnings: [],
    },
    {
      index: 1,
      path: 'D:\\CandorTestRoot\\cache\\b.bin',
      bytes: 4096,
      reason: 'Cache file',
      risk: 'review',
      selected: true,
      warnings: ['Deleting a synced file deletes it in the cloud too.'],
    },
    {
      index: 2,
      path: 'D:\\CandorTestRoot\\logs\\c.log',
      bytes: 1024,
      reason: 'Old log',
      risk: 'advanced',
      selected: false,
      warnings: [],
    },
  ],
  selectedBytes: 2048,
  notes: ['Quarantine on the same disk frees no space until it is purged.'],
};
