/**
 * The Schedule page's form state and its mapping to and from {@link ScheduleView}.
 *
 * Scheduled scans only report. Scheduled cleaning is off unless the user turns it on, uses
 * only the Safe rules typed (candor-gui refuses any other rule), and only prepares a plan the
 * user confirms later.
 */
import { parseRuleIds } from './rule-ids';
import type { ScheduleView, WhenKind, WhenView } from './views';

/** A radio choice of the "when" fields: off (scan only), daily or weekly. */
export type ScheduleKind = 'off' | WhenKind;

/** The editable "when" fields. */
export interface WhenDraft {
  kind: ScheduleKind;
  days: number[];
  hour: number;
  minute: number;
}

/** The whole form. */
export interface ScheduleForm {
  scan: WhenDraft;
  scanProfile: string;
  cleanEnabled: boolean;
  clean: WhenDraft;
  cleanRulesText: string;
}

/** The scan profile used when the view names none. */
export const DEFAULT_PROFILE = 'default';

/** The hour a new schedule starts at. */
const DEFAULT_HOUR = 12;

/** The last weekday number (0 = Sunday .. 6 = Saturday). */
const LAST_DAY = 6;

/**
 * The fields of a "when", or the given kind at the default time when there is none.
 *
 * @param when - The view's value, if any.
 * @param emptyKind - The kind shown when there is no value (`off` for scans).
 */
export function draftFromWhen(when: WhenView | null | undefined, emptyKind: ScheduleKind): WhenDraft {
  const hasWhen = when !== undefined && when !== null;

  if (!hasWhen) {
    const empty: WhenDraft = { kind: emptyKind, days: [], hour: DEFAULT_HOUR, minute: 0 };

    return empty;
  } // End of instruction if.

  const draft: WhenDraft = {
    kind: when.kind,
    days: [...when.days],
    hour: when.hour,
    minute: when.minute,
  };

  return draft;
} // End of function draftFromWhen.

/**
 * The view's "when" for a draft: null when off; hour, minute and days kept in range.
 *
 * @param draft - The edited fields.
 */
export function whenFromDraft(draft: WhenDraft): WhenView | null {
  const isOff = draft.kind === 'off';

  if (isOff) {
    return null;
  } // End of instruction if.

  const isWeekly = draft.kind === 'weekly';
  const days: number[] = isWeekly ? normalizeDays(draft.days) : [];
  const when: WhenView = {
    kind: isWeekly ? 'weekly' : 'daily',
    days,
    hour: clampWhole(draft.hour, 0, 23),
    minute: clampWhole(draft.minute, 0, 59),
  };

  return when;
} // End of function whenFromDraft.

/**
 * The form for a view. Cleaning stays off unless the view says it is on.
 *
 * @param view - What `schedule_get` returned.
 */
export function formFromView(view: ScheduleView): ScheduleForm {
  const profile = view.scanProfile.trim();
  const form: ScheduleForm = {
    scan: draftFromWhen(view.scan, 'off'),
    scanProfile: profile === '' ? DEFAULT_PROFILE : profile,
    cleanEnabled: view.cleanEnabled === true,
    clean: draftFromWhen(view.clean, 'weekly'),
    cleanRulesText: view.cleanRules.join(' '),
  };

  return form;
} // End of function formFromView.

/**
 * The view to save. With cleaning off, no cleaning time and no rules are sent.
 *
 * @param form - The edited form.
 */
export function viewFromForm(form: ScheduleForm): ScheduleView {
  const isCleaning = form.cleanEnabled;
  const view: ScheduleView = {
    scan: whenFromDraft(form.scan),
    scanProfile: form.scanProfile.trim(),
    cleanEnabled: isCleaning,
    cleanRules: isCleaning ? parseRuleIds(form.cleanRulesText) : [],
    clean: isCleaning ? whenFromDraft(form.clean) : null,
  };

  return view;
} // End of function viewFromForm.

/** Weekday numbers in range, sorted, without repeats. */
function normalizeDays(days: readonly number[]): number[] {
  const valid: number[] = days.filter((day: number) => Number.isInteger(day) && day >= 0 && day <= LAST_DAY);

  return [...new Set(valid)].sort((left: number, right: number) => left - right);
} // End of function normalizeDays.

/** A whole number within [low, high] (non-numbers become `low`). */
function clampWhole(value: number, low: number, high: number): number {
  const whole = Number.isFinite(value) ? Math.trunc(value) : low;

  return Math.min(Math.max(whole, low), high);
} // End of function clampWhole.
