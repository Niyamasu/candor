/**
 * The short labels of the interface. Their text comes only from `ui_text` (the `gui-*`
 * messages of i18n/en-US/gui.ftl), so components hold no English strings.
 */
import { inject, provide, ref, type InjectionKey, type Ref } from 'vue';

/** Every `gui-*` label id the frontend shows (a test checks each one is in gui.ftl). */
export const LABEL_IDS = [
  'gui-app-title',
  'gui-nav-label',
  'gui-nav-storage',
  'gui-nav-cleaning',
  'gui-nav-undo',
  'gui-nav-recover',
  'gui-nav-reports',
  'gui-nav-schedule',
  'gui-nav-privacy',
  'gui-nav-about',
  'gui-action-scan',
  'gui-action-build-plan',
  'gui-action-dry-run',
  'gui-action-execute',
  'gui-action-restore',
  'gui-action-recover',
  'gui-action-save',
  'gui-action-open-browser-page',
  'gui-action-sort-name',
  'gui-action-refresh',
  'gui-action-find-deleted',
  'gui-action-save-plan-report',
  'gui-action-save-execution-report',
  'gui-label-loading',
  'gui-label-empty',
  'gui-label-size',
  'gui-label-name',
  'gui-label-reason',
  'gui-label-risk',
  'gui-label-root',
  'gui-label-tree',
  'gui-label-files',
  'gui-label-folders',
  'gui-label-limitations',
  'gui-label-rule-list',
  'gui-label-plan',
  'gui-label-select',
  'gui-label-path',
  'gui-label-warnings',
  'gui-label-notes',
  'gui-label-selected-size',
  'gui-label-dry-run-needed',
  'gui-label-dry-run-result',
  'gui-label-execution-result',
  'gui-label-done',
  'gui-label-freed',
  'gui-label-skipped',
  'gui-risk-safe',
  'gui-risk-review',
  'gui-risk-advanced',
  'gui-label-undo-list',
  'gui-label-original-path',
  'gui-label-removed-at',
  'gui-label-location',
  'gui-label-restored',
  'gui-label-failed',
  'gui-label-volume',
  'gui-label-recoverable',
  'gui-label-detail',
  'gui-label-destination',
  'gui-label-recovered',
  'gui-label-recover-dry-run-result',
  'gui-label-report-plan',
  'gui-label-report-execution',
  'gui-label-trends',
  'gui-label-extension',
  'gui-label-first',
  'gui-label-latest',
  'gui-label-change',
  'gui-label-scan-schedule',
  'gui-label-schedule-off',
  'gui-label-daily',
  'gui-label-weekly',
  'gui-label-days',
  'gui-day-0',
  'gui-day-1',
  'gui-day-2',
  'gui-day-3',
  'gui-day-4',
  'gui-day-5',
  'gui-day-6',
  'gui-label-hour',
  'gui-label-minute',
  'gui-label-scan-profile',
  'gui-label-clean-schedule',
  'gui-label-clean-enabled',
  'gui-label-clean-hint',
  'gui-label-clean-rules',
  'gui-label-loss',
  'gui-label-include',
  'gui-label-route-native',
  'gui-label-route-os',
  'gui-label-version',
  'gui-label-data-folder',
  'gui-label-mode',
  'gui-label-portable',
  'gui-label-installed',
  'gui-about-no-updates',
  'gui-error-unavailable',
] as const;

/** One label id of {@link LABEL_IDS}. */
export type LabelId = (typeof LABEL_IDS)[number];

/** Looks a label up; a missing one shows its id, never an empty accessible name. */
export type LabelLookup = (id: LabelId) => string;

/** The labels `ui_text` returned, shared by every page. */
export const LABELS_KEY: InjectionKey<Ref<Readonly<Record<string, string>>>> = Symbol('candor-labels');

/**
 * True when `id` is one of the frontend's label ids.
 *
 * @param id - Any message id (for example a GuiError's).
 * @returns Whether it is a {@link LabelId}.
 */
export function isLabelId(id: string): id is LabelId {
  const known: readonly string[] = LABEL_IDS;

  return known.includes(id);
} // End of function isLabelId.

/**
 * Builds a lookup over a label table.
 *
 * @param labels - The table `ui_text` returned.
 * @returns A function giving the label text, or the id itself when the table lacks it.
 */
export function createLookup(labels: Ref<Readonly<Record<string, string>>>): LabelLookup {
  const lookup: LabelLookup = (id: LabelId): string => {
    const text: string | undefined = labels.value[id];
    const hasText = text !== undefined && text !== '';

    return hasText ? text : id;
  }; // End of function lookup.

  return lookup;
} // End of function createLookup.

/**
 * Shares the label table with every descendant component.
 *
 * @param labels - The reactive table, filled once `ui_text` answers.
 */
export function provideLabels(labels: Ref<Readonly<Record<string, string>>>): void {
  provide(LABELS_KEY, labels);
} // End of function provideLabels.

/**
 * The label lookup of the nearest ancestor that called {@link provideLabels}.
 *
 * @returns The lookup; with no provider every label shows its id.
 */
export function useLabels(): LabelLookup {
  const fallback: Ref<Readonly<Record<string, string>>> = ref({});
  const labels: Ref<Readonly<Record<string, string>>> = inject(LABELS_KEY, fallback);

  return createLookup(labels);
} // End of function useLabels.
