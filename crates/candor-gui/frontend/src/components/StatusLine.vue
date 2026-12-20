<script setup lang="ts">
/**
 * The live regions of a page: progress is announced politely, errors at once. Both regions
 * exist from the start, so screen readers announce every change.
 */
import { computed } from 'vue';

import { isLabelId, useLabels } from '../labels';
import type { GuiError } from '../views';

const props = defineProps<{
  busy: boolean;
  error: GuiError | null;
}>();

const label = useLabels();

const progressText = computed((): string => (props.busy ? label('gui-label-loading') : ''));

const errorText = computed((): string => {
  const error: GuiError | null = props.error;

  if (error === null) {
    return '';
  } // End of instruction if.

  const hasText = error.text !== '';
  const fallbackId = isLabelId(error.messageId) ? error.messageId : 'gui-error-unavailable';

  return hasText ? error.text : label(fallbackId);
}); // End of computed errorText.
</script>

<template>
  <div class="status-line">
    <p class="status-progress" role="status" aria-live="polite">{{ progressText }}</p>
    <p class="status-error" role="alert" aria-live="assertive">{{ errorText }}</p>
  </div>
</template>
