<script setup lang="ts">
/** What a dry run or a real run did: items done, space freed and what was skipped, and why. */
import { computed } from 'vue';

import { formatBytes, formatCount } from '../format';
import { useLabels, type LabelId } from '../labels';
import type { ExecutionView } from '../views';

const props = defineProps<{
  execution: ExecutionView;
}>();

const label = useLabels();

const titleId = computed((): LabelId =>
  props.execution.dryRun ? 'gui-label-dry-run-result' : 'gui-label-execution-result',
);

const hasFreed = computed((): boolean => {
  const freed: number | null | undefined = props.execution.freedBytes;

  return freed !== undefined && freed !== null;
}); // End of computed hasFreed.
</script>

<template>
  <section class="execution-summary" :aria-label="label(titleId)">
    <h3>{{ label(titleId) }}</h3>
    <dl class="facts">
      <dt>{{ label('gui-label-done') }}</dt>
      <dd>{{ formatCount(execution.done) }}</dd>
      <template v-if="hasFreed">
        <dt>{{ label('gui-label-freed') }}</dt>
        <dd>{{ formatBytes(execution.freedBytes ?? 0) }}</dd>
      </template>
    </dl>
    <template v-if="execution.skipped.length > 0">
      <h4>{{ label('gui-label-skipped') }}</h4>
      <ul class="skipped">
        <li v-for="(skip, position) in execution.skipped" :key="position">
          <span class="path">{{ skip.path }}</span>: {{ skip.reason }}
        </li>
      </ul>
    </template>
  </section>
</template>
