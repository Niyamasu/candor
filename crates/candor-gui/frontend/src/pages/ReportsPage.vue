<script setup lang="ts">
/**
 * Reports: the last plan and the last cleaning of this session, file-type trends from the scan
 * history, and "Save HTML report" (a Blob download of `report_html`; no iframe).
 */
import { computed, onMounted, shallowRef, useId } from 'vue';

import ExecutionSummary from '../components/ExecutionSummary.vue';
import PlanItemsTable from '../components/PlanItemsTable.vue';
import StatusLine from '../components/StatusLine.vue';
import { saveHtmlFile } from '../download';
import { formatBytes, formatSignedBytes } from '../format';
import { reportHtml, typeTrends } from '../ipc';
import { useLabels } from '../labels';
import { usePageStatus, useSessionRecord } from '../session';
import type { ReportKind, TrendPointView, TrendView } from '../views';

/** How many file types the trends table shows. */
const TREND_TOP = 10;

/** The file name each report is saved under. */
const REPORT_FILE_NAMES: Readonly<Record<ReportKind, string>> = {
  plan: 'candor-plan-report.html',
  execution: 'candor-cleaning-report.html',
};

/** One row of the trends table. */
interface TrendRow {
  readonly extension: string;
  readonly first: number;
  readonly latest: number;
  readonly change: number;
}

const label = useLabels();
const status = usePageStatus();
const session = useSessionRecord();
const headingId = useId();

const trends = shallowRef<TrendView[]>([]);

const trendRows = computed((): TrendRow[] => trends.value.flatMap(toTrendRow));
const hasPlan = computed((): boolean => session.lastPlan.value !== null);
const hasExecution = computed((): boolean => session.lastExecution.value !== null);

onMounted(() => {
  void loadTrends();
}); // End of callback onMounted.

/** Loads the file-type trends. */
async function loadTrends(): Promise<void> {
  const loaded: TrendView[] | null = await status.run(() => typeTrends(TREND_TOP));

  if (loaded !== null) {
    trends.value = loaded;
  } // End of instruction if.
} // End of function loadTrends.

/**
 * The first and latest size of one file type (no row when it has no points).
 *
 * @param trend - One extension's points, oldest first.
 */
function toTrendRow(trend: TrendView): TrendRow[] {
  const firstPoint: TrendPointView | undefined = trend.points[0];
  const latestPoint: TrendPointView | undefined = trend.points[trend.points.length - 1];

  if (firstPoint === undefined || latestPoint === undefined) {
    return [];
  } // End of instruction if.

  const row: TrendRow = {
    extension: trend.extension,
    first: firstPoint.bytes,
    latest: latestPoint.bytes,
    change: latestPoint.bytes - firstPoint.bytes,
  };

  return [row];
} // End of function toTrendRow.

/**
 * Asks candor-gui for the HTML report and saves it as a file.
 *
 * @param kind - `plan` or `execution`.
 */
async function saveReport(kind: ReportKind): Promise<void> {
  const html: string | null = await status.run(() => reportHtml(kind));

  if (html !== null) {
    saveHtmlFile(html, REPORT_FILE_NAMES[kind]);
  } // End of instruction if.
} // End of function saveReport.
</script>

<template>
  <section class="page reports-page" :aria-labelledby="headingId">
    <h2 :id="headingId">{{ label('gui-nav-reports') }}</h2>
    <StatusLine :busy="status.busy.value" :error="status.error.value" />

    <section class="report-block" :aria-label="label('gui-label-report-plan')">
      <h3>{{ label('gui-label-report-plan') }}</h3>
      <template v-if="session.lastPlan.value !== null">
        <ul v-if="session.lastPlan.value.notes.length > 0" class="notes">
          <li v-for="(note, position) in session.lastPlan.value.notes" :key="position">{{ note }}</li>
        </ul>
        <PlanItemsTable :items="session.lastPlan.value.items" :selected="null" />
      </template>
      <p v-else class="empty">{{ label('gui-label-empty') }}</p>
      <button type="button" :disabled="!hasPlan || status.busy.value" @click="saveReport('plan')">
        {{ label('gui-action-save-plan-report') }}
      </button>
    </section>

    <section class="report-block" :aria-label="label('gui-label-report-execution')">
      <h3>{{ label('gui-label-report-execution') }}</h3>
      <ExecutionSummary
        v-if="session.lastExecution.value !== null"
        :execution="session.lastExecution.value"
      />
      <p v-else class="empty">{{ label('gui-label-empty') }}</p>
      <button
        type="button"
        :disabled="!hasExecution || status.busy.value"
        @click="saveReport('execution')"
      >
        {{ label('gui-action-save-execution-report') }}
      </button>
    </section>

    <section class="report-block" :aria-label="label('gui-label-trends')">
      <h3>{{ label('gui-label-trends') }}</h3>
      <p v-if="trendRows.length === 0" class="empty">{{ label('gui-label-empty') }}</p>
      <table v-else class="data-table trends">
        <caption>{{ label('gui-label-trends') }}</caption>
        <thead>
          <tr>
            <th scope="col">{{ label('gui-label-extension') }}</th>
            <th scope="col" class="numeric">{{ label('gui-label-first') }}</th>
            <th scope="col" class="numeric">{{ label('gui-label-latest') }}</th>
            <th scope="col" class="numeric">{{ label('gui-label-change') }}</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="row in trendRows" :key="row.extension">
            <th scope="row">{{ row.extension }}</th>
            <td class="numeric">{{ formatBytes(row.first) }}</td>
            <td class="numeric">{{ formatBytes(row.latest) }}</td>
            <td class="numeric">{{ formatSignedBytes(row.change) }}</td>
          </tr>
        </tbody>
      </table>
    </section>
  </section>
</template>
