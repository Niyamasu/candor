<script setup lang="ts">
/**
 * Privacy (G): each item is a separate choice and starts off. What will be lost is stated
 * first; the default action is the browser's own clear-data page. Candor's own removal of
 * whole files (browser closed) or the Windows call goes through a plan confirmed like any
 * cleaning plan.
 */
import { computed, onMounted, shallowRef, useId } from 'vue';

import PlanReview from '../components/PlanReview.vue';
import StatusLine from '../components/StatusLine.vue';
import { privacyItems, privacyOpenPage, privacyPlan } from '../ipc';
import { useLabels, type LabelId } from '../labels';
import { usePageStatus, useSessionRecord } from '../session';
import type { ExecutionView, PlanView, PrivacyItemView, PrivacyRouteId } from '../views';

/** The note shown for each route other than the browser page. */
const ROUTE_LABELS: Readonly<Record<Exclude<PrivacyRouteId, 'browser-page'>, LabelId>> = {
  'native-whole-file': 'gui-label-route-native',
  'os-mechanism': 'gui-label-route-os',
};

const label = useLabels();
const status = usePageStatus();
const session = useSessionRecord();
const headingId = useId();
const idPrefix = useId();

const items = shallowRef<PrivacyItemView[]>([]);
const chosen = shallowRef<Set<string>>(new Set());
const plan = shallowRef<PlanView | null>(null);

const canBuildPlan = computed((): boolean => {
  const hasChoice = chosen.value.size > 0;

  return hasChoice && !status.busy.value;
}); // End of computed canBuildPlan.

onMounted(() => {
  void load();
}); // End of callback onMounted.

/** Loads the items; nothing is chosen, whatever the view says. */
async function load(): Promise<void> {
  const loaded: PrivacyItemView[] | null = await status.run(() => privacyItems());

  if (loaded !== null) {
    items.value = loaded;
    chosen.value = new Set();
  } // End of instruction if.
} // End of function load.

/** True when the item offers the browser's own clear-data page. */
function hasBrowserPage(item: PrivacyItemView): boolean {
  return item.routes.includes('browser-page');
} // End of function hasBrowserPage.

/** The routes Candor can carry out itself (they need a confirmed plan). */
function ownRoutes(item: PrivacyItemView): Array<Exclude<PrivacyRouteId, 'browser-page'>> {
  return item.routes.filter(
    (route: string): route is Exclude<PrivacyRouteId, 'browser-page'> =>
      route === 'native-whole-file' || route === 'os-mechanism',
  );
} // End of function ownRoutes.

/** True when the item can go into a removal plan. */
function canInclude(item: PrivacyItemView): boolean {
  return ownRoutes(item).length > 0;
} // End of function canInclude.

/** The element id of an item's heading. */
function headingOf(item: PrivacyItemView): string {
  return `${idPrefix}-${item.id}`;
} // End of function headingOf.

/** Opens the browser's own clear-data page for an item. */
async function openBrowserPage(item: PrivacyItemView): Promise<void> {
  await status.run(() => privacyOpenPage(item.id));
} // End of function openBrowserPage.

/** Includes or leaves out an item. */
function toggle(item: PrivacyItemView): void {
  const next = new Set(chosen.value);
  const wasChosen = next.has(item.id);

  if (wasChosen) {
    next.delete(item.id);
  } else {
    next.add(item.id);
  } // End of instruction if.

  chosen.value = next;
} // End of function toggle.

/** Builds the removal plan of the chosen items (confirmed below, after a dry run). */
async function buildPlan(): Promise<void> {
  if (!canBuildPlan.value) {
    return;
  } // End of instruction if.

  const itemIds: string[] = [...chosen.value];
  const built: PlanView | null = await status.run(() => privacyPlan(itemIds));

  if (built !== null) {
    plan.value = built;
    session.lastPlan.value = built;
    session.lastExecution.value = null;
  } // End of instruction if.
} // End of function buildPlan.

/** Keeps a real run for the Reports page. */
function onExecuted(execution: ExecutionView): void {
  session.lastExecution.value = execution;
} // End of function onExecuted.
</script>

<template>
  <section class="page privacy-page" :aria-labelledby="headingId">
    <h2 :id="headingId">{{ label('gui-nav-privacy') }}</h2>
    <StatusLine :busy="status.busy.value" :error="status.error.value" />
    <p v-if="items.length === 0" class="empty">{{ label('gui-label-empty') }}</p>
    <article
      v-for="item in items"
      :key="item.id"
      class="privacy-item"
      :aria-labelledby="headingOf(item)"
    >
      <h3 :id="headingOf(item)">{{ item.label }}</h3>
      <p class="loss"><strong>{{ label('gui-label-loss') }}:</strong> {{ item.loss }}</p>
      <ul v-if="item.notes.length > 0" class="notes">
        <li v-for="(note, position) in item.notes" :key="position">{{ note }}</li>
      </ul>
      <div class="routes">
        <button
          v-if="hasBrowserPage(item)"
          type="button"
          class="primary open-browser-page"
          :disabled="status.busy.value"
          :aria-describedby="headingOf(item)"
          @click="openBrowserPage(item)"
        >
          {{ label('gui-action-open-browser-page') }}
        </button>
        <template v-if="canInclude(item)">
          <p v-for="route in ownRoutes(item)" :key="route" class="route-note">
            {{ label(ROUTE_LABELS[route]) }}
          </p>
          <label class="choice">
            <input
              type="checkbox"
              class="include"
              :checked="chosen.has(item.id)"
              :disabled="status.busy.value"
              :aria-describedby="headingOf(item)"
              @change="toggle(item)"
            />
            {{ label('gui-label-include') }}
          </label>
        </template>
      </div>
    </article>
    <div v-if="items.length > 0" class="actions">
      <button type="button" class="build-plan" :disabled="!canBuildPlan" @click="buildPlan">
        {{ label('gui-action-build-plan') }}
      </button>
    </div>
    <PlanReview v-if="plan !== null" :plan="plan" @executed="onExecuted" />
  </section>
</template>
