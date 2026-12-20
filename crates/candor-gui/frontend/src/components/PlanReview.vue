<script setup lang="ts">
/**
 * Confirms a pending plan: every item with its size, reason, risk and warnings; Review items
 * start unchecked; "Clean" is enabled only after a dry run of exactly the current selection.
 * The plan id and hash go back to candor-gui, which refuses anything that does not match.
 */
import { computed, ref, shallowRef, useId, watch } from 'vue';

import { formatBytes } from '../format';
import { planExecute } from '../ipc';
import { useLabels } from '../labels';
import {
  initialSelection,
  selectedBytes,
  selectionKey,
  sortedSelection,
} from '../plan-selection';
import { usePageStatus } from '../session';
import type { ExecutionView, PlanView } from '../views';
import ExecutionSummary from './ExecutionSummary.vue';
import PlanItemsTable from './PlanItemsTable.vue';
import StatusLine from './StatusLine.vue';

const props = defineProps<{
  plan: PlanView;
}>();

const emit = defineEmits<{
  executed: [execution: ExecutionView];
}>();

const label = useLabels();
const status = usePageStatus();
const hintId = useId();

const selected = shallowRef<Set<number>>(initialSelection(props.plan.items));
const dryRun = shallowRef<ExecutionView | null>(null);
const dryRunKey = ref<string | null>(null);
const result = shallowRef<ExecutionView | null>(null);
const consumed = ref(false);

watch(
  () => props.plan,
  (plan: PlanView) => {
    selected.value = initialSelection(plan.items);
    dryRun.value = null;
    dryRunKey.value = null;
    result.value = null;
    consumed.value = false;
  }, // End of callback plan changed.
);

const currentKey = computed((): string => selectionKey(props.plan.planId, selected.value));
const totalSelected = computed((): number => selectedBytes(props.plan.items, selected.value));
const isLocked = computed((): boolean => status.busy.value || consumed.value);

const canDryRun = computed((): boolean => {
  const hasSelection = selected.value.size > 0;

  return hasSelection && !isLocked.value;
}); // End of computed canDryRun.

const canExecute = computed((): boolean => {
  const coveredByDryRun = dryRunKey.value === currentKey.value;

  return canDryRun.value && coveredByDryRun;
}); // End of computed canExecute.

/** Checks or unchecks one item; any change asks for a new dry run. */
function toggle(index: number): void {
  const next = new Set(selected.value);
  const wasChecked = next.has(index);

  if (wasChecked) {
    next.delete(index);
  } else {
    next.add(index);
  } // End of instruction if.

  selected.value = next;
} // End of function toggle.

/** Sends the current selection to `plan_execute`. */
function execute(isDryRun: boolean): Promise<ExecutionView | null> {
  const request = {
    planId: props.plan.planId,
    planHash: props.plan.planHash,
    selected: sortedSelection(selected.value),
    dryRun: isDryRun,
  };

  return status.run(() => planExecute(request));
} // End of function execute.

/** Dry-runs the current selection and remembers which selection it covered. */
async function runDryRun(): Promise<void> {
  const coveredKey = currentKey.value;
  const execution: ExecutionView | null = await execute(true);

  if (execution !== null) {
    dryRun.value = execution;
    dryRunKey.value = coveredKey;
  } // End of instruction if.
} // End of function runDryRun.

/** Cleans the dry-run selection; the plan cannot be run twice. */
async function runForReal(): Promise<void> {
  if (!canExecute.value) {
    return;
  } // End of instruction if.

  const execution: ExecutionView | null = await execute(false);

  if (execution !== null) {
    result.value = execution;
    consumed.value = true;
    emit('executed', execution);
  } // End of instruction if.
} // End of function runForReal.
</script>

<template>
  <section class="plan-review" :aria-label="label('gui-label-plan')">
    <template v-if="plan.notes.length > 0">
      <h3>{{ label('gui-label-notes') }}</h3>
      <ul class="notes">
        <li v-for="(note, position) in plan.notes" :key="position">{{ note }}</li>
      </ul>
    </template>
    <PlanItemsTable
      :items="plan.items"
      :selected="selected"
      :disabled="isLocked"
      @toggle="toggle"
    />
    <p class="selected-size">
      <span>{{ label('gui-label-selected-size') }}</span>: {{ formatBytes(totalSelected) }}
    </p>
    <div class="actions">
      <button type="button" class="dry-run" :disabled="!canDryRun" @click="runDryRun">
        {{ label('gui-action-dry-run') }}
      </button>
      <button
        type="button"
        class="execute danger"
        :disabled="!canExecute"
        :aria-describedby="hintId"
        @click="runForReal"
      >
        {{ label('gui-action-execute') }}
      </button>
    </div>
    <p :id="hintId" class="hint">{{ label('gui-label-dry-run-needed') }}</p>
    <StatusLine :busy="status.busy.value" :error="status.error.value" />
    <ExecutionSummary v-if="dryRun !== null" :execution="dryRun" />
    <ExecutionSummary v-if="result !== null" :execution="result" />
  </section>
</template>
