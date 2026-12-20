<script setup lang="ts">
/**
 * Schedule: the scheduled scan (report only) and the scheduled cleaning plan, which is off
 * until the user turns it on, takes only Safe rules (candor-gui refuses others) and only
 * prepares a plan the user confirms later.
 */
import { onMounted, ref, useId } from 'vue';

import StatusLine from '../components/StatusLine.vue';
import WhenFields from '../components/WhenFields.vue';
import { scheduleGet, scheduleSet } from '../ipc';
import { useLabels } from '../labels';
import {
  DEFAULT_PROFILE,
  draftFromWhen,
  formFromView,
  viewFromForm,
  type ScheduleForm,
  type ScheduleKind,
} from '../schedule-form';
import { usePageStatus } from '../session';
import type { ScheduleView } from '../views';

/** The kinds a scheduled scan offers. */
const SCAN_KINDS: readonly ScheduleKind[] = ['off', 'daily', 'weekly'];
/** The kinds a scheduled cleaning plan offers (its checkbox turns it off). */
const CLEAN_KINDS: readonly ScheduleKind[] = ['daily', 'weekly'];

const label = useLabels();
const status = usePageStatus();
const headingId = useId();
const profileId = useId();
const cleanToggleId = useId();
const rulesId = useId();
const hintId = useId();

const form = ref<ScheduleForm>({
  scan: draftFromWhen(null, 'off'),
  scanProfile: DEFAULT_PROFILE,
  cleanEnabled: false,
  clean: draftFromWhen(null, 'weekly'),
  cleanRulesText: '',
});

onMounted(() => {
  void load();
}); // End of callback onMounted.

/** Shows the saved schedule. */
async function load(): Promise<void> {
  const view: ScheduleView | null = await status.run(() => scheduleGet());

  if (view !== null) {
    form.value = formFromView(view);
  } // End of instruction if.
} // End of function load.

/** Saves the schedule and shows what candor-gui kept. */
async function save(): Promise<void> {
  const request: ScheduleView = viewFromForm(form.value);
  const saved: ScheduleView | null = await status.run(() => scheduleSet(request));

  if (saved !== null) {
    form.value = formFromView(saved);
  } // End of instruction if.
} // End of function save.
</script>

<template>
  <section class="page schedule-page" :aria-labelledby="headingId">
    <h2 :id="headingId">{{ label('gui-nav-schedule') }}</h2>
    <form class="stacked-form" @submit.prevent="save">
      <WhenFields
        v-model="form.scan"
        legend-id="gui-label-scan-schedule"
        :kinds="SCAN_KINDS"
        :disabled="status.busy.value"
      />
      <div class="field">
        <label :for="profileId">{{ label('gui-label-scan-profile') }}</label>
        <input
          :id="profileId"
          v-model="form.scanProfile"
          type="text"
          autocomplete="off"
          spellcheck="false"
          :disabled="status.busy.value"
        />
      </div>

      <fieldset class="clean-schedule" :disabled="status.busy.value">
        <legend>{{ label('gui-label-clean-schedule') }}</legend>
        <p :id="hintId" class="hint">{{ label('gui-label-clean-hint') }}</p>
        <div class="field">
          <input
            :id="cleanToggleId"
            v-model="form.cleanEnabled"
            type="checkbox"
            class="clean-toggle"
            :aria-describedby="hintId"
          />
          <label :for="cleanToggleId">{{ label('gui-label-clean-enabled') }}</label>
        </div>
        <template v-if="form.cleanEnabled">
          <WhenFields
            v-model="form.clean"
            legend-id="gui-label-clean-schedule"
            :kinds="CLEAN_KINDS"
            :disabled="status.busy.value"
          />
          <div class="field">
            <label :for="rulesId">{{ label('gui-label-clean-rules') }}</label>
            <input
              :id="rulesId"
              v-model="form.cleanRulesText"
              type="text"
              autocomplete="off"
              spellcheck="false"
              :aria-describedby="hintId"
            />
          </div>
        </template>
      </fieldset>

      <div class="actions">
        <button type="submit" :disabled="status.busy.value">{{ label('gui-action-save') }}</button>
      </div>
    </form>
    <StatusLine :busy="status.busy.value" :error="status.error.value" />
  </section>
</template>
