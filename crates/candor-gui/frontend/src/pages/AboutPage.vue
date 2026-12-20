<script setup lang="ts">
/** About: version, data folder, install mode, and the statement that Candor never updates itself. */
import { computed, onMounted, shallowRef, useId } from 'vue';

import StatusLine from '../components/StatusLine.vue';
import { appInfo } from '../ipc';
import { useLabels, type LabelId } from '../labels';
import { usePageStatus } from '../session';
import type { AppInfoView } from '../views';

const label = useLabels();
const status = usePageStatus();
const headingId = useId();

const info = shallowRef<AppInfoView | null>(null);

const modeId = computed((): LabelId =>
  info.value?.portable === true ? 'gui-label-portable' : 'gui-label-installed',
);

onMounted(() => {
  void load();
}); // End of callback onMounted.

/** Loads the version and data folder. */
async function load(): Promise<void> {
  const loaded: AppInfoView | null = await status.run(() => appInfo());

  if (loaded !== null) {
    info.value = loaded;
  } // End of instruction if.
} // End of function load.
</script>

<template>
  <section class="page about-page" :aria-labelledby="headingId">
    <h2 :id="headingId">{{ label('gui-nav-about') }}</h2>
    <StatusLine :busy="status.busy.value" :error="status.error.value" />
    <dl v-if="info !== null" class="facts">
      <dt>{{ label('gui-label-version') }}</dt>
      <dd class="version">{{ info.version }}</dd>
      <dt>{{ label('gui-label-data-folder') }}</dt>
      <dd class="path data-dir">{{ info.dataDir }}</dd>
      <dt>{{ label('gui-label-mode') }}</dt>
      <dd>{{ label(modeId) }}</dd>
    </dl>
    <p class="no-updates">{{ label('gui-about-no-updates') }}</p>
  </section>
</template>
