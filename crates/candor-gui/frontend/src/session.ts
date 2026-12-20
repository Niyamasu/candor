/**
 * State shared between pages: the last plan and the last execution (shown again on the
 * Reports page), plus the busy and error state each page announces through `aria-live`.
 */
import {
  computed,
  inject,
  provide,
  ref,
  shallowRef,
  type InjectionKey,
  type Ref,
  type ShallowRef,
} from 'vue';

import { toGuiError } from './ipc';
import type { ExecutionView, GuiError, PlanView } from './views';

/** The last plan and execution of this session. */
export interface SessionRecord {
  readonly lastPlan: ShallowRef<PlanView | null>;
  readonly lastExecution: ShallowRef<ExecutionView | null>;
}

/** A page's progress and error state. */
export interface PageStatus {
  /** True while at least one command of the page runs. */
  readonly busy: Readonly<Ref<boolean>>;
  readonly error: ShallowRef<GuiError | null>;
  /**
   * Runs one command: marks the page busy, clears the last error, and keeps the new one.
   *
   * @returns The command's result, or null when it failed (the error is then shown).
   */
  readonly run: <TResult>(task: () => Promise<TResult>) => Promise<TResult | null>;
}

/** The injection key of the shared {@link SessionRecord}. */
export const SESSION_KEY: InjectionKey<SessionRecord> = Symbol('candor-session');

/** A new, empty session record. */
export function createSessionRecord(): SessionRecord {
  const record: SessionRecord = {
    lastPlan: shallowRef<PlanView | null>(null),
    lastExecution: shallowRef<ExecutionView | null>(null),
  };

  return record;
} // End of function createSessionRecord.

/**
 * Shares the session record with every page.
 *
 * @param record - The record App created.
 */
export function provideSessionRecord(record: SessionRecord): void {
  provide(SESSION_KEY, record);
} // End of function provideSessionRecord.

/** The shared session record (a fresh one when no ancestor provides it). */
export function useSessionRecord(): SessionRecord {
  return inject(SESSION_KEY, createSessionRecord, true);
} // End of function useSessionRecord.

/** A page's busy and error state, with a runner that fills them. */
export function usePageStatus(): PageStatus {
  const pending = ref(0);
  const busy = computed((): boolean => pending.value > 0);
  const error = shallowRef<GuiError | null>(null);

  async function run<TResult>(task: () => Promise<TResult>): Promise<TResult | null> {
    pending.value += 1;
    error.value = null;

    try {
      const result: TResult = await task();

      return result;
    } catch (reason: unknown) {
      error.value = toGuiError(reason);

      return null;
    } finally {
      pending.value -= 1;
    } // End of instruction try.
  } // End of function run.

  const status: PageStatus = { busy, error, run };

  return status;
} // End of function usePageStatus.
