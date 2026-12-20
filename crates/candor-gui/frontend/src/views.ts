/**
 * TypeScript mirrors of the view models candor-gui sends (serde `camelCase`).
 *
 * Every sentence inside a view is already rendered by Rust through the Fluent files; the
 * frontend only adds the short labels it gets from `ui_text`.
 */

/** The error every command rejects with: the Fluent message id and its rendered text. */
export interface GuiError {
  readonly messageId: string;
  readonly text: string;
}

/** One built-in cleaning rule the Cleaning page offers. */
export interface RuleChoiceView {
  readonly id: string;
  readonly title: string;
  readonly risk: string;
}

/** `app_info`: version, data folder, install mode and the built-in rules. */
export interface AppInfoView {
  readonly version: string;
  readonly dataDir: string;
  readonly portable: boolean;
  readonly rules: readonly RuleChoiceView[];
}

/** One scanned root of `scan_start`. */
export interface RootView {
  readonly node: number;
  readonly name: string;
}

/** `scan_start`: the roots, the counts and what the scan could not see. */
export interface ScanView {
  readonly roots: readonly RootView[];
  readonly files: number;
  readonly folders: number;
  readonly limitations: readonly string[];
}

/** The order `tree_page` returns children in. */
export type TreeSort = 'size-descending' | 'name-ascending';

/** One child row of a `tree_page` result. */
export interface EntryView {
  readonly node: number;
  readonly name: string;
  readonly bytes: number;
  readonly hasChildren: boolean;
}

/** `tree_page`: one page of a node's children. */
export interface PageView {
  readonly node: number;
  readonly totalChildren: number;
  readonly offset: number;
  readonly entries: readonly EntryView[];
}

/** The risk ids a plan item carries (Review is never pre-selected). */
export type RiskId = 'safe' | 'review' | 'advanced';

/** One item of a cleaning plan. */
export interface PlanItemView {
  readonly index: number;
  readonly path: string;
  readonly bytes: number;
  readonly reason: string;
  readonly risk: string;
  readonly selected: boolean;
  readonly warnings: readonly string[];
}

/** `plan_build` / `privacy_plan`: a pending plan the user confirms by id and hash. */
export interface PlanView {
  readonly planId: string;
  readonly planHash: string;
  readonly items: readonly PlanItemView[];
  readonly selectedBytes: number;
  readonly notes: readonly string[];
}

/** One item an execution skipped, with its rendered reason. */
export interface SkipView {
  readonly path: string;
  readonly reason: string;
}

/** `plan_execute`: what a dry run or a real run did. */
export interface ExecutionView {
  readonly dryRun: boolean;
  readonly done: number;
  readonly freedBytes?: number | null;
  readonly skipped: readonly SkipView[];
}

/** One entry of `undo_list`. */
export interface UndoEntryView {
  readonly entryId: string;
  readonly originalPath: string;
  readonly bytes: number;
  readonly removedAt: string;
  readonly location: string;
}

/** `undo_restore`: how many came back and the rendered failures. */
export interface RestoreView {
  readonly restored: number;
  readonly failed: readonly string[];
}

/** One candidate of `recover_list`. */
export interface RecoverableView {
  readonly id: string;
  readonly name: string;
  readonly bytes: number;
  readonly detail: string;
}

/** `recover_files`: a dry run's plan hash and planned files, or how many were recovered. */
export interface RecoverResultView {
  readonly dryRun: boolean;
  readonly planHash: string;
  readonly planned: readonly string[];
  readonly recovered: number;
  readonly failed: readonly string[];
}

/** Which report `report_html` renders. */
export type ReportKind = 'plan' | 'execution';

/** One point of a file-type trend. */
export interface TrendPointView {
  readonly finishedAt: string;
  readonly bytes: number;
}

/** `type_trends`: one extension's total size per finished scan. */
export interface TrendView {
  readonly extension: string;
  readonly points: readonly TrendPointView[];
}

/** How often a scheduled task runs. */
export type WhenKind = 'daily' | 'weekly';

/** When a scheduled task runs (days: 0 = Sunday .. 6 = Saturday, used by `weekly`). */
export interface WhenView {
  readonly kind: WhenKind;
  readonly days: readonly number[];
  readonly hour: number;
  readonly minute: number;
}

/** `schedule_get` / `schedule_set`: the scheduled scan and the scheduled cleaning plan. */
export interface ScheduleView {
  readonly scan?: WhenView | null;
  readonly scanProfile: string;
  readonly cleanEnabled: boolean;
  readonly cleanRules: readonly string[];
  readonly clean?: WhenView | null;
}

/** The ways a privacy item can be cleared, default first. */
export type PrivacyRouteId = 'browser-page' | 'native-whole-file' | 'os-mechanism';

/** One privacy item: what is lost comes first, and nothing is selected. */
export interface PrivacyItemView {
  readonly id: string;
  readonly label: string;
  readonly loss: string;
  readonly notes: readonly string[];
  readonly routes: readonly string[];
  readonly selected: boolean;
}
