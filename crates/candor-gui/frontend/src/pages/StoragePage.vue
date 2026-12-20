<script setup lang="ts">
/** Storage: scan a folder or drive (read-only) and browse it as a paged, virtualized tree. */
import { computed, ref, shallowRef, useId } from 'vue';

import StatusLine from '../components/StatusLine.vue';
import TreeView from '../components/TreeView.vue';
import { formatCount } from '../format';
import { scanStart } from '../ipc';
import { useLabels } from '../labels';
import { usePageStatus } from '../session';
import type { ScanView, TreeSort } from '../views';

const label = useLabels();
const status = usePageStatus();
const rootId = useId();
const headingId = useId();

const root = ref('');
const scan = shallowRef<ScanView | null>(null);
const sort = ref<TreeSort>('size-descending');

const canScan = computed((): boolean => {
  const hasRoot = root.value.trim() !== '';

  return hasRoot && !status.busy.value;
}); // End of computed canScan.

const isSortedByName = computed((): boolean => sort.value === 'name-ascending');

/** Scans the chosen root and shows its tree. */
async function startScan(): Promise<void> {
  if (!canScan.value) {
    return;
  } // End of instruction if.

  const chosenRoot = root.value.trim();
  const result: ScanView | null = await status.run(() => scanStart(chosenRoot));

  if (result !== null) {
    scan.value = result;
  } // End of instruction if.
} // End of function startScan.

/** Switches between largest-first and name order. */
function toggleSort(): void {
  sort.value = isSortedByName.value ? 'size-descending' : 'name-ascending';
} // End of function toggleSort.
</script>

<template>
  <section class="page storage-page" :aria-labelledby="headingId">
    <h2 :id="headingId">{{ label('gui-nav-storage') }}</h2>
    <form class="inline-form" @submit.prevent="startScan">
      <label :for="rootId">{{ label('gui-label-root') }}</label>
      <input :id="rootId" v-model="root" type="text" autocomplete="off" spellcheck="false" />
      <button type="submit" :disabled="!canScan">{{ label('gui-action-scan') }}</button>
    </form>
    <StatusLine :busy="status.busy.value" :error="status.error.value" />
    <template v-if="scan !== null">
      <dl class="facts">
        <dt>{{ label('gui-label-files') }}</dt>
        <dd>{{ formatCount(scan.files) }}</dd>
        <dt>{{ label('gui-label-folders') }}</dt>
        <dd>{{ formatCount(scan.folders) }}</dd>
      </dl>
      <template v-if="scan.limitations.length > 0">
        <h3>{{ label('gui-label-limitations') }}</h3>
        <ul class="limitations">
          <li v-for="(limitation, position) in scan.limitations" :key="position">
            {{ limitation }}
          </li>
        </ul>
      </template>
      <div class="toolbar">
        <button type="button" class="sort-toggle" :aria-pressed="isSortedByName" @click="toggleSort">
          {{ label('gui-action-sort-name') }}
        </button>
      </div>
      <TreeView :roots="scan.roots" :sort="sort" />
    </template>
  </section>
</template>
