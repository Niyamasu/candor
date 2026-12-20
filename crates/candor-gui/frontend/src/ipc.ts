/**
 * One typed wrapper over Tauri's `invoke` for each candor-gui command.
 *
 * The command list is frozen: it must match `candor_gui::COMMANDS`, `build.rs`, the
 * `generate_handler!` list and the only capability (a test compares it with `src/lib.rs`).
 * Every wrapper rejects with a {@link GuiError}; a rejection of another shape (a Tauri
 * internal error) becomes `gui-error-unavailable` with no text, so no English text from the
 * runtime reaches the screen.
 */
import { invoke } from '@tauri-apps/api/core';

import type {
  AppInfoView,
  ExecutionView,
  GuiError,
  PageView,
  PlanView,
  PrivacyItemView,
  RecoverResultView,
  RecoverableView,
  ReportKind,
  RestoreView,
  ScanView,
  ScheduleView,
  TreeSort,
  TrendView,
  UndoEntryView,
} from './views';

/** Every command the frontend may call, in the order of `candor_gui::COMMANDS`. */
export const COMMANDS = [
  'ui_text',
  'app_info',
  'scan_start',
  'tree_page',
  'plan_build',
  'plan_execute',
  'undo_list',
  'undo_restore',
  'recover_list',
  'recover_files',
  'report_html',
  'type_trends',
  'schedule_get',
  'schedule_set',
  'privacy_items',
  'privacy_open_page',
  'privacy_plan',
] as const;

/** A command name of {@link COMMANDS}. */
export type CommandName = (typeof COMMANDS)[number];

/** The message id used when a rejection is not a {@link GuiError}. */
export const FALLBACK_ERROR_ID = 'gui-error-unavailable';

/** The largest page `tree_page` accepts. */
export const MAX_PAGE_LIMIT = 1000;

/** Arguments of one invoke call (camelCase; Tauri maps them to the Rust snake_case names). */
type CommandArgs = Readonly<Record<string, unknown>>;

/**
 * True when `value` has the shape of a {@link GuiError}.
 *
 * @param value - Any rejection reason.
 * @returns Whether it carries a string `messageId` and a string `text`.
 */
export function isGuiError(value: unknown): value is GuiError {
  const isObject = typeof value === 'object' && value !== null;

  if (!isObject) {
    return false;
  } // End of instruction if.

  const record = value as Record<string, unknown>;
  const hasMessageId = typeof record['messageId'] === 'string';
  const hasText = typeof record['text'] === 'string';

  return hasMessageId && hasText;
} // End of function isGuiError.

/**
 * Turns any rejection reason into a {@link GuiError} the page can show.
 *
 * @param reason - What `invoke` rejected with.
 * @returns The reason itself when it is a GuiError, else the fallback id with no text.
 */
export function toGuiError(reason: unknown): GuiError {
  const isKnown = isGuiError(reason);

  if (isKnown) {
    return reason;
  } // End of instruction if.

  const fallback: GuiError = {
    messageId: FALLBACK_ERROR_ID,
    text: '',
  };

  return fallback;
} // End of function toGuiError.

/**
 * Calls one command and normalises its rejection.
 *
 * @param command - The command name.
 * @param args - Its camelCase arguments, if any.
 * @returns The command's result.
 */
async function call<TResult>(command: CommandName, args?: CommandArgs): Promise<TResult> {
  try {
    const result: TResult = await invoke<TResult>(command, args);

    return result;
  } catch (reason: unknown) {
    const error: GuiError = toGuiError(reason);

    throw error;
  } // End of instruction try.
} // End of function call.

/** The `gui-*` labels (messages without arguments), rendered in the user's language. */
export function uiText(): Promise<Record<string, string>> {
  return call<Record<string, string>>('ui_text');
} // End of function uiText.

/** The version, data folder and install mode. */
export function appInfo(): Promise<AppInfoView> {
  return call<AppInfoView>('app_info');
} // End of function appInfo.

/**
 * Scans `root` (read-only) and keeps the tree for paging.
 *
 * @param root - The folder or drive to scan.
 */
export function scanStart(root: string): Promise<ScanView> {
  return call<ScanView>('scan_start', { root });
} // End of function scanStart.

/** Arguments of {@link treePage}. */
export interface TreePageRequest {
  readonly node: number;
  readonly offset: number;
  readonly limit: number;
  readonly sort: TreeSort;
}

/**
 * One page of a node's children; the tree is never sent whole.
 *
 * @param request - Node id, offset, page size (1 to {@link MAX_PAGE_LIMIT}) and order.
 */
export function treePage(request: TreePageRequest): Promise<PageView> {
  return call<PageView>('tree_page', {
    node: request.node,
    offset: request.offset,
    limit: request.limit,
    sort: request.sort,
  });
} // End of function treePage.

/**
 * Builds a cleaning plan and keeps it pending until it is confirmed by id and hash.
 *
 * @param ruleIds - The rules to use; empty for all enabled rules.
 */
export function planBuild(ruleIds: readonly string[]): Promise<PlanView> {
  return call<PlanView>('plan_build', { ruleIds });
} // End of function planBuild.

/** Arguments of {@link planExecute}. */
export interface PlanExecuteRequest {
  readonly planId: string;
  readonly planHash: string;
  readonly selected: readonly number[];
  readonly dryRun: boolean;
}

/**
 * Dry-runs or executes the selected items of the pending plan.
 *
 * @param request - The plan id and hash, the selected item indexes and the dry-run choice.
 */
export function planExecute(request: PlanExecuteRequest): Promise<ExecutionView> {
  return call<ExecutionView>('plan_execute', {
    planId: request.planId,
    planHash: request.planHash,
    selected: request.selected,
    dryRun: request.dryRun,
  });
} // End of function planExecute.

/** What can be restored from the quarantine. */
export function undoList(): Promise<UndoEntryView[]> {
  return call<UndoEntryView[]>('undo_list');
} // End of function undoList.

/**
 * Restores quarantined entries to their original places.
 *
 * @param entryIds - The entries to restore.
 */
export function undoRestore(entryIds: readonly string[]): Promise<RestoreView> {
  return call<RestoreView>('undo_restore', { entryIds });
} // End of function undoRestore.

/**
 * Lists deleted files that can be recovered from `volume` (read-only).
 *
 * @param volume - The drive to search, for example `D:`.
 */
export function recoverList(volume: string): Promise<RecoverableView[]> {
  return call<RecoverableView[]>('recover_list', { volume });
} // End of function recoverList.

/**
 * Previews (dry run) or recovers the chosen files into `destination` (refused on the source
 * drive). A real run needs the `planHash` of a dry run of the same files and destination.
 *
 * @param ids - The candidates to recover.
 * @param destination - A folder on another drive.
 * @param dryRun - True to list what would be written without writing anything.
 * @param planHash - The dry run's plan hash (null for a dry run).
 */
export function recoverFiles(
  ids: readonly string[],
  destination: string,
  dryRun: boolean,
  planHash: string | null,
): Promise<RecoverResultView> {
  return call<RecoverResultView>('recover_files', { ids, destination, dryRun, planHash });
} // End of function recoverFiles.

/**
 * The self-contained HTML report of the last plan or execution.
 *
 * @param kind - `plan` or `execution`.
 */
export function reportHtml(kind: ReportKind): Promise<string> {
  return call<string>('report_html', { kind });
} // End of function reportHtml.

/**
 * File-type size trends from the scan history.
 *
 * @param top - How many extensions to return.
 */
export function typeTrends(top: number): Promise<TrendView[]> {
  return call<TrendView[]>('type_trends', { top });
} // End of function typeTrends.

/** The scheduled scan and the scheduled cleaning plan. */
export function scheduleGet(): Promise<ScheduleView> {
  return call<ScheduleView>('schedule_get');
} // End of function scheduleGet.

/**
 * Saves the schedule (registers or removes Candor's own tasks).
 *
 * @param schedule - The schedule to apply.
 */
export function scheduleSet(schedule: ScheduleView): Promise<ScheduleView> {
  return call<ScheduleView>('schedule_set', { schedule });
} // End of function scheduleSet.

/** The privacy items, each off, with what will be lost. */
export function privacyItems(): Promise<PrivacyItemView[]> {
  return call<PrivacyItemView[]>('privacy_items');
} // End of function privacyItems.

/**
 * Opens the browser's own clear-data page for one item (the default route).
 *
 * @param itemId - The item.
 */
export function privacyOpenPage(itemId: string): Promise<null> {
  return call<null>('privacy_open_page', { itemId });
} // End of function privacyOpenPage.

/**
 * Builds a plan for the native route of the chosen items (confirmed like any plan).
 *
 * @param itemIds - The chosen items.
 */
export function privacyPlan(itemIds: readonly string[]): Promise<PlanView> {
  return call<PlanView>('privacy_plan', { itemIds });
} // End of function privacyPlan.
