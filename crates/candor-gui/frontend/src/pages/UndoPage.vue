<script setup lang="ts">
/**
 * Undo: what Candor moved to its quarantine, restorable to the original place. Separate from
 * Recover, which looks for files deleted outside Candor. Nothing starts selected.
 */
import { computed, onMounted, shallowRef, useId } from 'vue';

import StatusLine from '../components/StatusLine.vue';
import { formatBytes, formatCount } from '../format';
import { undoList, undoRestore } from '../ipc';
import { useLabels } from '../labels';
import { usePageStatus } from '../session';
import type { RestoreView, UndoEntryView } from '../views';

const label = useLabels();
const status = usePageStatus();
const headingId = useId();

const entries = shallowRef<UndoEntryView[]>([]);
const selected = shallowRef<Set<string>>(new Set());
const result = shallowRef<RestoreView | null>(null);

const canRestore = computed((): boolean => {
  const hasSelection = selected.value.size > 0;

  return hasSelection && !status.busy.value;
}); // End of computed canRestore.

onMounted(() => {
  void refresh();
}); // End of callback onMounted.

/** Reloads the list and clears the selection. */
async function refresh(): Promise<void> {
  const loaded: UndoEntryView[] | null = await status.run(() => undoList());

  if (loaded !== null) {
    entries.value = loaded;
    selected.value = new Set();
  } // End of instruction if.
} // End of function refresh.

/** Checks or unchecks one entry. */
function toggle(entryId: string): void {
  const next = new Set(selected.value);
  const wasChecked = next.has(entryId);

  if (wasChecked) {
    next.delete(entryId);
  } else {
    next.add(entryId);
  } // End of instruction if.

  selected.value = next;
} // End of function toggle.

/** Restores the checked entries, then reloads the list. */
async function restore(): Promise<void> {
  if (!canRestore.value) {
    return;
  } // End of instruction if.

  const entryIds: string[] = [...selected.value];
  const restored: RestoreView | null = await status.run(() => undoRestore(entryIds));

  if (restored !== null) {
    result.value = restored;
    await refresh();
  } // End of instruction if.
} // End of function restore.
</script>

<template>
  <section class="page undo-page" :aria-labelledby="headingId">
    <h2 :id="headingId">{{ label('gui-nav-undo') }}</h2>
    <div class="toolbar">
      <button type="button" :disabled="status.busy.value" @click="refresh">
        {{ label('gui-action-refresh') }}
      </button>
    </div>
    <StatusLine :busy="status.busy.value" :error="status.error.value" />
    <p v-if="entries.length === 0" class="empty">{{ label('gui-label-empty') }}</p>
    <table v-else class="data-table undo-entries">
      <caption>{{ label('gui-label-undo-list') }}</caption>
      <thead>
        <tr>
          <th scope="col">{{ label('gui-label-select') }}</th>
          <th scope="col">{{ label('gui-label-original-path') }}</th>
          <th scope="col" class="numeric">{{ label('gui-label-size') }}</th>
          <th scope="col">{{ label('gui-label-removed-at') }}</th>
          <th scope="col">{{ label('gui-label-location') }}</th>
        </tr>
      </thead>
      <tbody>
        <tr v-for="entry in entries" :key="entry.entryId">
          <td>
            <input
              type="checkbox"
              :checked="selected.has(entry.entryId)"
              :disabled="status.busy.value"
              :aria-label="entry.originalPath"
              @change="toggle(entry.entryId)"
            />
          </td>
          <td class="path">{{ entry.originalPath }}</td>
          <td class="numeric">{{ formatBytes(entry.bytes) }}</td>
          <td>{{ entry.removedAt }}</td>
          <td class="path">{{ entry.location }}</td>
        </tr>
      </tbody>
    </table>
    <div class="actions">
      <button type="button" :disabled="!canRestore" @click="restore">
        {{ label('gui-action-restore') }}
      </button>
    </div>
    <section v-if="result !== null" class="result" :aria-label="label('gui-label-restored')">
      <dl class="facts">
        <dt>{{ label('gui-label-restored') }}</dt>
        <dd>{{ formatCount(result.restored) }}</dd>
      </dl>
      <template v-if="result.failed.length > 0">
        <h3>{{ label('gui-label-failed') }}</h3>
        <ul class="failed">
          <li v-for="(failure, position) in result.failed" :key="position">{{ failure }}</li>
        </ul>
      </template>
    </section>
  </section>
</template>
