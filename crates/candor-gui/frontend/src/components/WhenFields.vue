<script setup lang="ts">
/** The "when" fields of a scheduled task: kind, weekdays (weekly) and time of day. */
import { computed, useId } from 'vue';

import { useLabels, type LabelId } from '../labels';
import type { ScheduleKind, WhenDraft } from '../schedule-form';

const props = defineProps<{
  legendId: LabelId;
  kinds: readonly ScheduleKind[];
  disabled: boolean;
}>();

const draft = defineModel<WhenDraft>({ required: true });

const label = useLabels();
const groupName = useId();
const hourId = useId();
const minuteId = useId();

/** The label of each kind. */
const KIND_LABELS: Readonly<Record<ScheduleKind, LabelId>> = {
  off: 'gui-label-schedule-off',
  daily: 'gui-label-daily',
  weekly: 'gui-label-weekly',
};

/** The weekday labels, 0 = Sunday .. 6 = Saturday. */
const DAY_LABELS: readonly LabelId[] = [
  'gui-day-0',
  'gui-day-1',
  'gui-day-2',
  'gui-day-3',
  'gui-day-4',
  'gui-day-5',
  'gui-day-6',
];

const isOff = computed((): boolean => draft.value.kind === 'off');
const isWeekly = computed((): boolean => draft.value.kind === 'weekly');
const timeDisabled = computed((): boolean => props.disabled || isOff.value);

/** Chooses a kind. */
function setKind(kind: ScheduleKind): void {
  draft.value = { ...draft.value, kind };
} // End of function setKind.

/** Adds or removes a weekday. */
function toggleDay(day: number): void {
  const hasDay = draft.value.days.includes(day);
  const days: number[] = hasDay
    ? draft.value.days.filter((candidate: number) => candidate !== day)
    : [...draft.value.days, day];

  draft.value = { ...draft.value, days };
} // End of function toggleDay.

/** Reads a number field. */
function numberOf(event: Event): number {
  const input = event.target as HTMLInputElement;

  return input.valueAsNumber;
} // End of function numberOf.

/** Sets the hour. */
function setHour(event: Event): void {
  draft.value = { ...draft.value, hour: numberOf(event) };
} // End of function setHour.

/** Sets the minute. */
function setMinute(event: Event): void {
  draft.value = { ...draft.value, minute: numberOf(event) };
} // End of function setMinute.
</script>

<template>
  <fieldset class="when-fields" :disabled="disabled">
    <legend>{{ label(legendId) }}</legend>
    <div class="choice-row">
      <label v-for="kind in kinds" :key="kind" class="choice">
        <input
          type="radio"
          :name="groupName"
          :value="kind"
          :checked="draft.kind === kind"
          @change="setKind(kind)"
        />
        {{ label(KIND_LABELS[kind]) }}
      </label>
    </div>
    <fieldset v-if="isWeekly" class="days">
      <legend>{{ label('gui-label-days') }}</legend>
      <label v-for="(dayLabel, day) in DAY_LABELS" :key="day" class="choice">
        <input type="checkbox" :checked="draft.days.includes(day)" @change="toggleDay(day)" />
        {{ label(dayLabel) }}
      </label>
    </fieldset>
    <div class="time-row">
      <label :for="hourId">{{ label('gui-label-hour') }}</label>
      <input
        :id="hourId"
        type="number"
        min="0"
        max="23"
        step="1"
        :value="draft.hour"
        :disabled="timeDisabled"
        @change="setHour"
      />
      <label :for="minuteId">{{ label('gui-label-minute') }}</label>
      <input
        :id="minuteId"
        type="number"
        min="0"
        max="59"
        step="1"
        :value="draft.minute"
        :disabled="timeDisabled"
        @change="setMinute"
      />
    </div>
  </fieldset>
</template>
