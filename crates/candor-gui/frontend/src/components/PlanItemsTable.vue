<script setup lang="ts">
/**
 * The items of a plan: path, size, reason, risk and warnings, with a checkbox per item when
 * a selection is given (the Reports page shows the same table read-only).
 */
import { formatBytes } from '../format';
import { useLabels, type LabelId } from '../labels';
import { riskId } from '../plan-selection';
import type { PlanItemView, RiskId } from '../views';

const props = defineProps<{
  items: readonly PlanItemView[];
  selected: ReadonlySet<number> | null;
  disabled?: boolean;
}>();

const emit = defineEmits<{
  toggle: [index: number];
}>();

const label = useLabels();

/** The label of each risk id. */
const RISK_LABELS: Readonly<Record<RiskId, LabelId>> = {
  safe: 'gui-risk-safe',
  review: 'gui-risk-review',
  advanced: 'gui-risk-advanced',
};

/** The risk shown for an item: its label, or the text as sent when the id is unknown. */
function riskText(item: PlanItemView): string {
  const id: RiskId | null = riskId(item.risk);

  return id === null ? item.risk : label(RISK_LABELS[id]);
} // End of function riskText.

/** True when the item's checkbox is checked. */
function isChecked(item: PlanItemView): boolean {
  return props.selected !== null && props.selected.has(item.index);
} // End of function isChecked.

/** Reports a checkbox change to the parent. */
function onToggle(item: PlanItemView): void {
  emit('toggle', item.index);
} // End of function onToggle.
</script>

<template>
  <table class="data-table plan-items">
    <caption>{{ label('gui-label-plan') }}</caption>
    <thead>
      <tr>
        <th v-if="selected !== null" scope="col">{{ label('gui-label-select') }}</th>
        <th scope="col">{{ label('gui-label-path') }}</th>
        <th scope="col" class="numeric">{{ label('gui-label-size') }}</th>
        <th scope="col">{{ label('gui-label-reason') }}</th>
        <th scope="col">{{ label('gui-label-risk') }}</th>
        <th scope="col">{{ label('gui-label-warnings') }}</th>
      </tr>
    </thead>
    <tbody>
      <tr v-for="item in items" :key="item.index" :data-risk="riskId(item.risk) ?? 'unknown'">
        <td v-if="selected !== null">
          <input
            type="checkbox"
            :checked="isChecked(item)"
            :disabled="disabled"
            :aria-label="item.path"
            @change="onToggle(item)"
          />
        </td>
        <td class="path">{{ item.path }}</td>
        <td class="numeric">{{ formatBytes(item.bytes) }}</td>
        <td>{{ item.reason }}</td>
        <td>{{ riskText(item) }}</td>
        <td>
          <ul v-if="item.warnings.length > 0" class="warnings">
            <li v-for="(warning, position) in item.warnings" :key="position">{{ warning }}</li>
          </ul>
        </td>
      </tr>
    </tbody>
  </table>
</template>
