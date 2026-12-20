<script setup lang="ts">
/**
 * Recover: look for files deleted outside Candor on one drive (read-only) and copy the chosen
 * ones to a folder on another drive. Separate from Undo. Nothing starts selected, and a dry
 * run of exactly the chosen files and folder comes before any file is written.
 */
import { computed, ref, shallowRef, useId } from 'vue';

import StatusLine from '../components/StatusLine.vue';
import { formatBytes, formatCount } from '../format';
import { recoverFiles, recoverList } from '../ipc';
import { useLabels } from '../labels';
import { usePageStatus } from '../session';
import type { RecoverResultView, RecoverableView } from '../views';

const label = useLabels();
const status = usePageStatus();
const headingId = useId();
const volumeId = useId();
const destinationId = useId();

const volume = ref('');
const destination = ref('');
const candidates = shallowRef<RecoverableView[]>([]);
const selected = shallowRef<Set<string>>(new Set());
const searched = ref(false);
const result = shallowRef<RecoverResultView | null>(null);
const preview = shallowRef<RecoverResultView | null>(null);
const previewKey = ref('');

/** The key of a request: the sorted ids and the destination. */
function requestKey(ids: readonly string[], target: string): string {
  return JSON.stringify([[...ids].sort(), target]);
} // End of function requestKey.

/** The chosen ids, sorted. */
function chosenIds(): string[] {
  return [...selected.value].sort();
} // End of function chosenIds.

const canSearch = computed((): boolean => {
  const hasVolume = volume.value.trim() !== '';

  return hasVolume && !status.busy.value;
}); // End of computed canSearch.

const canDryRun = computed((): boolean => {
  const hasSelection = selected.value.size > 0;
  const hasDestination = destination.value.trim() !== '';

  return hasSelection && hasDestination && !status.busy.value;
}); // End of computed canDryRun.

const canRecover = computed((): boolean => {
  const hasPreview = preview.value !== null;
  const isPreviewed = previewKey.value === requestKey(chosenIds(), destination.value.trim());

  return canDryRun.value && hasPreview && isPreviewed;
}); // End of computed canRecover.

/** Lists the recoverable files of the chosen drive. */
async function search(): Promise<void> {
  if (!canSearch.value) {
    return;
  } // End of instruction if.

  const chosenVolume = volume.value.trim();
  const found: RecoverableView[] | null = await status.run(() => recoverList(chosenVolume));

  if (found !== null) {
    candidates.value = found;
    selected.value = new Set();
    searched.value = true;
    result.value = null;
    preview.value = null;
  } // End of instruction if.
} // End of function search.

/** Checks or unchecks one candidate. */
function toggle(id: string): void {
  const next = new Set(selected.value);
  const wasChecked = next.has(id);

  if (wasChecked) {
    next.delete(id);
  } else {
    next.add(id);
  } // End of instruction if.

  selected.value = next;
} // End of function toggle.

/** Lists what recovering the checked files would write; nothing is written. */
async function dryRun(): Promise<void> {
  if (!canDryRun.value) {
    return;
  } // End of instruction if.

  const ids: string[] = chosenIds();
  const target = destination.value.trim();
  const previewed: RecoverResultView | null = await status.run(() =>
    recoverFiles(ids, target, true, null),
  );

  if (previewed !== null) {
    preview.value = previewed;
    previewKey.value = requestKey(ids, target);
    result.value = null;
  } // End of instruction if.
} // End of function dryRun.

/** Recovers exactly the dry-run files into the dry-run folder. */
async function recover(): Promise<void> {
  const shown: RecoverResultView | null = preview.value;

  if (!canRecover.value || shown === null) {
    return;
  } // End of instruction if.

  const ids: string[] = chosenIds();
  const target = destination.value.trim();
  const recovered: RecoverResultView | null = await status.run(() =>
    recoverFiles(ids, target, false, shown.planHash),
  );

  if (recovered !== null) {
    result.value = recovered;
    preview.value = null;
  } // End of instruction if.
} // End of function recover.
</script>

<template>
  <section class="page recover-page" :aria-labelledby="headingId">
    <h2 :id="headingId">{{ label('gui-nav-recover') }}</h2>
    <form class="inline-form" @submit.prevent="search">
      <label :for="volumeId">{{ label('gui-label-volume') }}</label>
      <input :id="volumeId" v-model="volume" type="text" autocomplete="off" spellcheck="false" />
      <button type="submit" :disabled="!canSearch">{{ label('gui-action-find-deleted') }}</button>
    </form>
    <StatusLine :busy="status.busy.value" :error="status.error.value" />
    <template v-if="searched">
      <p v-if="candidates.length === 0" class="empty">{{ label('gui-label-empty') }}</p>
      <table v-else class="data-table recoverable">
        <caption>{{ label('gui-label-recoverable') }}</caption>
        <thead>
          <tr>
            <th scope="col">{{ label('gui-label-select') }}</th>
            <th scope="col">{{ label('gui-label-name') }}</th>
            <th scope="col" class="numeric">{{ label('gui-label-size') }}</th>
            <th scope="col">{{ label('gui-label-detail') }}</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="candidate in candidates" :key="candidate.id">
            <td>
              <input
                type="checkbox"
                :checked="selected.has(candidate.id)"
                :disabled="status.busy.value"
                :aria-label="candidate.name"
                @change="toggle(candidate.id)"
              />
            </td>
            <td class="path">{{ candidate.name }}</td>
            <td class="numeric">{{ formatBytes(candidate.bytes) }}</td>
            <td>{{ candidate.detail }}</td>
          </tr>
        </tbody>
      </table>
      <form class="inline-form" @submit.prevent="recover">
        <label :for="destinationId">{{ label('gui-label-destination') }}</label>
        <input
          :id="destinationId"
          v-model="destination"
          type="text"
          autocomplete="off"
          spellcheck="false"
        />
        <button type="button" :disabled="!canDryRun" @click="dryRun">{{ label('gui-action-dry-run') }}</button>
        <button type="submit" :disabled="!canRecover">{{ label('gui-action-recover') }}</button>
      </form>
      <p v-if="canDryRun && !canRecover" class="hint">{{ label('gui-label-dry-run-needed') }}</p>
    </template>
    <section
      v-if="preview !== null"
      class="preview"
      :aria-label="label('gui-label-recover-dry-run-result')"
    >
      <h3>{{ label('gui-label-recover-dry-run-result') }}</h3>
      <ul class="planned">
        <li v-for="(line, position) in preview.planned" :key="position">{{ line }}</li>
      </ul>
    </section>
    <section v-if="result !== null" class="result" :aria-label="label('gui-label-recovered')">
      <dl class="facts">
        <dt>{{ label('gui-label-recovered') }}</dt>
        <dd>{{ formatCount(result.recovered) }}</dd>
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
