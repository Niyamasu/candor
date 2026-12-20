<script setup lang="ts">
/**
 * The window: a tab list of the eight pages (WAI-ARIA tabs: Left/Right move, Home/End jump)
 * and the selected page. Labels load once from `ui_text`; pages keep their state while
 * hidden.
 */
import { computed, nextTick, onMounted, ref, useId, watch, type Component } from 'vue';

import StatusLine from './components/StatusLine.vue';
import { uiText } from './ipc';
import { tabTargetIndex } from './keyboard';
import { createLookup, provideLabels, type LabelId } from './labels';
import AboutPage from './pages/AboutPage.vue';
import CleaningPage from './pages/CleaningPage.vue';
import PrivacyPage from './pages/PrivacyPage.vue';
import RecoverPage from './pages/RecoverPage.vue';
import ReportsPage from './pages/ReportsPage.vue';
import SchedulePage from './pages/SchedulePage.vue';
import StoragePage from './pages/StoragePage.vue';
import UndoPage from './pages/UndoPage.vue';
import { createSessionRecord, provideSessionRecord, usePageStatus } from './session';

/** One page of the tab list. */
interface PageEntry {
  readonly key: string;
  readonly labelId: LabelId;
  readonly component: Component;
}

/** The first page, shown at start. */
const FIRST_PAGE: PageEntry = { key: 'storage', labelId: 'gui-nav-storage', component: StoragePage };

/** The pages, in tab order. Undo and Recover are separate pages. */
const PAGES: readonly PageEntry[] = [
  FIRST_PAGE,
  { key: 'cleaning', labelId: 'gui-nav-cleaning', component: CleaningPage },
  { key: 'undo', labelId: 'gui-nav-undo', component: UndoPage },
  { key: 'recover', labelId: 'gui-nav-recover', component: RecoverPage },
  { key: 'reports', labelId: 'gui-nav-reports', component: ReportsPage },
  { key: 'schedule', labelId: 'gui-nav-schedule', component: SchedulePage },
  { key: 'privacy', labelId: 'gui-nav-privacy', component: PrivacyPage },
  { key: 'about', labelId: 'gui-nav-about', component: AboutPage },
];

const labels = ref<Readonly<Record<string, string>>>({});
const label = createLookup(labels);
const status = usePageStatus();
const idPrefix = useId();
const panelId = `${idPrefix}-panel`;
const tabList = ref<HTMLElement | null>(null);
const activeIndex = ref(0);

provideLabels(labels);
provideSessionRecord(createSessionRecord());

const activePage = computed((): PageEntry => PAGES[activeIndex.value] ?? FIRST_PAGE);

watch(
  () => label('gui-app-title'),
  (title: string) => {
    document.title = title;
  }, // End of callback title changed.
  { immediate: true },
);

onMounted(() => {
  void loadLabels();
}); // End of callback onMounted.

/** Loads the labels in the user's language. */
async function loadLabels(): Promise<void> {
  const loaded: Record<string, string> | null = await status.run(() => uiText());

  if (loaded !== null) {
    labels.value = loaded;
  } // End of instruction if.
} // End of function loadLabels.

/** The element id of a page's tab. */
function tabId(page: PageEntry): string {
  return `${idPrefix}-tab-${page.key}`;
} // End of function tabId.

/** Shows a page. */
function selectTab(index: number): void {
  activeIndex.value = index;
} // End of function selectTab.

/** Moves between tabs with the arrow keys, Home and End, and focuses the new tab. */
async function onTabKeydown(event: KeyboardEvent, index: number): Promise<void> {
  const target: number | null = tabTargetIndex(event.key, index, PAGES.length);

  if (target === null) {
    return;
  } // End of instruction if.

  event.preventDefault();
  selectTab(target);
  await nextTick();

  const tabs: HTMLElement[] = tabElements();

  tabs[target]?.focus();
} // End of function onTabKeydown.

/** The tab buttons, in order. */
function tabElements(): HTMLElement[] {
  const container: HTMLElement | null = tabList.value;

  return container === null ? [] : [...container.querySelectorAll<HTMLElement>('[role="tab"]')];
} // End of function tabElements.
</script>

<template>
  <div class="app-shell">
    <header class="app-header">
      <h1>{{ label('gui-app-title') }}</h1>
    </header>
    <StatusLine :busy="status.busy.value" :error="status.error.value" />
    <div
      ref="tabList"
      class="tab-list"
      role="tablist"
      aria-orientation="horizontal"
      :aria-label="label('gui-nav-label')"
    >
      <button
        v-for="(page, index) in PAGES"
        :id="tabId(page)"
        :key="page.key"
        type="button"
        role="tab"
        class="tab"
        :aria-selected="index === activeIndex"
        :aria-controls="index === activeIndex ? panelId : undefined"
        :tabindex="index === activeIndex ? 0 : -1"
        @click="selectTab(index)"
        @keydown="onTabKeydown($event, index)"
      >
        {{ label(page.labelId) }}
      </button>
    </div>
    <main class="app-main">
      <div
        :id="panelId"
        role="tabpanel"
        class="tab-panel"
        :aria-labelledby="tabId(activePage)"
        tabindex="0"
      >
        <KeepAlive>
          <component :is="activePage.component" :key="activePage.key" />
        </KeepAlive>
      </div>
    </main>
  </div>
</template>
