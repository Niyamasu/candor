/**
 * Selection rules of a cleaning plan on screen. Only Safe items the core already selected start
 * checked: Review (and any risk the frontend does not know) is never pre-selected, even if a
 * view says otherwise. A real run is allowed only for the exact selection a dry run covered.
 */
import type { PlanItemView, RiskId } from './views';

/** The risk ids the frontend knows. */
const RISK_IDS: readonly RiskId[] = ['safe', 'review', 'advanced'];

/**
 * The risk id of a plan item's `risk` field, or null when it is not one the frontend knows.
 *
 * @param risk - The item's risk as sent by candor-gui.
 * @returns `safe`, `review`, `advanced` or null.
 */
export function riskId(risk: string): RiskId | null {
  const normalized = risk.trim().toLowerCase();
  const found: RiskId | undefined = RISK_IDS.find((id: RiskId) => id === normalized);

  return found ?? null;
} // End of function riskId.

/**
 * True when an item may start checked: the core selected it and it is Safe.
 *
 * @param item - One plan item.
 */
export function isPreselected(item: PlanItemView): boolean {
  const isSafe = riskId(item.risk) === 'safe';

  return item.selected && isSafe;
} // End of function isPreselected.

/**
 * The indexes checked when a plan is first shown.
 *
 * @param items - The plan's items.
 */
export function initialSelection(items: readonly PlanItemView[]): Set<number> {
  const preselected: number[] = items
    .filter((item: PlanItemView) => isPreselected(item))
    .map((item: PlanItemView) => item.index);

  return new Set(preselected);
} // End of function initialSelection.

/**
 * The selected indexes in ascending order (what `plan_execute` receives).
 *
 * @param selected - The checked indexes.
 */
export function sortedSelection(selected: ReadonlySet<number>): number[] {
  return [...selected].sort((left: number, right: number) => left - right);
} // End of function sortedSelection.

/**
 * A stable key of one plan's selection, used to tie a dry run to the real run.
 *
 * @param planId - The plan id.
 * @param selected - The checked indexes.
 */
export function selectionKey(planId: string, selected: ReadonlySet<number>): string {
  const indexes: string = sortedSelection(selected).join(',');

  return `${planId}:${indexes}`;
} // End of function selectionKey.

/**
 * The total size of the checked items.
 *
 * @param items - The plan's items.
 * @param selected - The checked indexes.
 */
export function selectedBytes(items: readonly PlanItemView[], selected: ReadonlySet<number>): number {
  let total = 0;

  for (const item of items) {
    const isChecked = selected.has(item.index);

    if (isChecked) {
      total += item.bytes;
    } // End of instruction if.
  } // End of instruction for.

  return total;
} // End of function selectedBytes.
