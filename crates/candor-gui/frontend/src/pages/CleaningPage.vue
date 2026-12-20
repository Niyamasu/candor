<script setup lang="ts">
/**
 * Cleaning: build a plan (all enabled rules, or the rules ticked in the list), review every
 * item, dry run, then clean exactly the dry-run selection.
 */
import { onMounted, shallowRef, useId } from 'vue';

import PlanReview from '../components/PlanReview.vue';
import StatusLine from '../components/StatusLine.vue';
import { appInfo, planBuild } from '../ipc';
import { useLabels, type LabelId } from '../labels';
import { riskId } from '../plan-selection';
import { usePageStatus, useSessionRecord } from '../session';
import type { AppInfoView, ExecutionView, PlanView, RiskId, RuleChoiceView } from '../views';

const label = useLabels();
const status = usePageStatus();
const session = useSessionRecord();
const headingId = useId();

/** The label of each risk id. */
const RISK_LABELS: Readonly<Record<RiskId, LabelId>> = {
  safe: 'gui-risk-safe',
  review: 'gui-risk-review',
  advanced: 'gui-risk-advanced',
};

const rules = shallowRef<readonly RuleChoiceView[]>([]);
const chosen = shallowRef<Set<string>>(new Set());
const plan = shallowRef<PlanView | null>(null);

onMounted(() => {
  void loadRules();
}); // End of callback onMounted.

/** Loads the built-in rule list (none ticked: a plan then uses every enabled rule). */
async function loadRules(): Promise<void> {
  const info: AppInfoView | null = await status.run(() => appInfo());

  if (info !== null) {
    rules.value = info.rules;
  } // End of instruction if.
} // End of function loadRules.

/** The risk shown for a rule: its label, or the text as sent when the id is unknown. */
function riskText(rule: RuleChoiceView): string {
  const id: RiskId | null = riskId(rule.risk);

  return id === null ? rule.risk : label(RISK_LABELS[id]);
} // End of function riskText.

/** Ticks or unticks one rule. */
function toggle(id: string): void {
  const next = new Set(chosen.value);
  const wasChosen = next.has(id);

  if (wasChosen) {
    next.delete(id);
  } else {
    next.add(id);
  } // End of instruction if.

  chosen.value = next;
} // End of function toggle.

/** The ticked rule ids, in the list's order (empty means every enabled rule). */
function chosenIds(): string[] {
  return rules.value.filter((rule) => chosen.value.has(rule.id)).map((rule) => rule.id);
} // End of function chosenIds.

/** Builds a new plan and keeps it for this page and the Reports page. */
async function buildPlan(): Promise<void> {
  const ruleIds: string[] = chosenIds();
  const built: PlanView | null = await status.run(() => planBuild(ruleIds));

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
  <section class="page cleaning-page" :aria-labelledby="headingId">
    <h2 :id="headingId">{{ label('gui-nav-cleaning') }}</h2>
    <form class="rule-form" @submit.prevent="buildPlan">
      <fieldset class="rule-list">
        <legend>{{ label('gui-label-rule-list') }}</legend>
        <label v-for="rule in rules" :key="rule.id" class="rule-choice">
          <input
            type="checkbox"
            :value="rule.id"
            :checked="chosen.has(rule.id)"
            :disabled="status.busy.value"
            @change="toggle(rule.id)"
          />
          <span class="rule-title">{{ rule.title }}</span>
          <span class="rule-risk">{{ riskText(rule) }}</span>
          <code class="rule-id">{{ rule.id }}</code>
        </label>
      </fieldset>
      <button type="submit" :disabled="status.busy.value">{{ label('gui-action-build-plan') }}</button>
    </form>
    <StatusLine :busy="status.busy.value" :error="status.error.value" />
    <PlanReview v-if="plan !== null" :plan="plan" @executed="onExecuted" />
  </section>
</template>
