import { describe, expect, it } from 'vitest';

import { saveHtmlFile } from '../src/download';
import { formatBytes, formatSignedBytes } from '../src/format';
import { tabTargetIndex } from '../src/keyboard';
import { initialSelection, isPreselected, riskId, selectedBytes, selectionKey } from '../src/plan-selection';
import { parseRuleIds } from '../src/rule-ids';
import { draftFromWhen, formFromView, viewFromForm, whenFromDraft } from '../src/schedule-form';
import type { PlanItemView, ScheduleView } from '../src/views';
import { PLAN } from './fixtures';

describe('tabTargetIndex', () => {
  it('wraps with the arrows and jumps with Home and End', () => {
    expect(tabTargetIndex('ArrowRight', 7, 8)).toBe(0);
    expect(tabTargetIndex('ArrowLeft', 0, 8)).toBe(7);
    expect(tabTargetIndex('ArrowRight', 2, 8)).toBe(3);
    expect(tabTargetIndex('Home', 5, 8)).toBe(0);
    expect(tabTargetIndex('End', 1, 8)).toBe(7);
  });

  it('ignores other keys and an empty list', () => {
    expect(tabTargetIndex('ArrowDown', 1, 8)).toBeNull();
    expect(tabTargetIndex('Enter', 1, 8)).toBeNull();
    expect(tabTargetIndex('ArrowRight', 0, 0)).toBeNull();
  });
});

describe('formatBytes', () => {
  it('uses IEC units like the CLI', () => {
    expect(formatBytes(0)).toBe('0 B');
    expect(formatBytes(512)).toBe('512 B');
    expect(formatBytes(1536)).toMatch(/^1.50 KiB$/u);
    expect(formatBytes(3 * 1024 ** 3)).toMatch(/^3.00 GiB$/u);
  });

  it('shows invalid sizes as 0 B and signs changes', () => {
    expect(formatBytes(-5)).toBe('0 B');
    expect(formatBytes(Number.NaN)).toBe('0 B');
    expect(formatSignedBytes(-512)).toBe('-512 B');
    expect(formatSignedBytes(0)).toBe('0 B');
    expect(formatSignedBytes(2048)).toMatch(/^\+2.00 KiB$/u);
  });
});

describe('plan selection', () => {
  const item = (risk: string, selected: boolean): PlanItemView => ({
    index: 0,
    path: 'x',
    bytes: 1,
    reason: 'r',
    risk,
    selected,
    warnings: [],
  });

  it('pre-selects only Safe items the core selected', () => {
    expect(isPreselected(item('safe', true))).toBe(true);
    expect(isPreselected(item('Safe', true))).toBe(true);
    expect(isPreselected(item('safe', false))).toBe(false);
  });

  it('never pre-selects Review, Advanced or an unknown risk, even when marked selected', () => {
    expect(isPreselected(item('review', true))).toBe(false);
    expect(isPreselected(item('advanced', true))).toBe(false);
    expect(isPreselected(item('something-new', true))).toBe(false);
    expect([...initialSelection(PLAN.items)]).toEqual([0]);
  });

  it('knows the risk ids and sums the selected sizes', () => {
    expect(riskId(' REVIEW ')).toBe('review');
    expect(riskId('other')).toBeNull();
    expect(selectedBytes(PLAN.items, new Set([0, 1]))).toBe(6144);
    expect(selectionKey('p', new Set([2, 0]))).toBe('p:0,2');
  });
});

describe('schedule form', () => {
  const stored: ScheduleView = {
    scan: { kind: 'weekly', days: [5, 1, 1, 9], hour: 25, minute: -3 },
    scanProfile: ' nightly ',
    cleanEnabled: false,
    cleanRules: [],
    clean: null,
  };

  it('keeps scheduled cleaning off by default and sends no rules while it is off', () => {
    const form = formFromView({ scanProfile: '', cleanEnabled: false, cleanRules: [] });

    expect(form.cleanEnabled).toBe(false);
    expect(form.scan.kind).toBe('off');

    form.cleanRulesText = 'temp-files browser-cache';

    const view = viewFromForm(form);

    expect(view.cleanEnabled).toBe(false);
    expect(view.cleanRules).toEqual([]);
    expect(view.clean).toBeNull();
    expect(view.scan).toBeNull();
  });

  it('sends the typed rules and the time once cleaning is turned on', () => {
    const form = formFromView(stored);

    form.cleanEnabled = true;
    form.cleanRulesText = 'temp-files, temp-files thumbnails';

    const view = viewFromForm(form);

    expect(view.cleanRules).toEqual(['temp-files', 'thumbnails']);
    expect(view.clean).toEqual({ kind: 'weekly', days: [], hour: 12, minute: 0 });
    expect(view.scanProfile).toBe('nightly');
  });

  it('keeps days, hour and minute in range', () => {
    const when = whenFromDraft(draftFromWhen(stored.scan, 'off'));

    expect(when).toEqual({ kind: 'weekly', days: [1, 5], hour: 23, minute: 0 });
    expect(whenFromDraft({ kind: 'daily', days: [3], hour: 4.7, minute: 30 })).toEqual({
      kind: 'daily',
      days: [],
      hour: 4,
      minute: 30,
    });
    expect(whenFromDraft({ kind: 'off', days: [], hour: 1, minute: 1 })).toBeNull();
  });

  it('splits rule ids on spaces and commas', () => {
    expect(parseRuleIds('  a, b  c,,a ')).toEqual(['a', 'b', 'c']);
    expect(parseRuleIds('   ')).toEqual([]);
  });
});

describe('saveHtmlFile', () => {
  it('downloads a Blob through a temporary link and revokes its URL afterwards', () => {
    const created: Blob[] = [];
    const revoked: string[] = [];
    const clicked: string[] = [];
    const later: Array<() => void> = [];
    const realClick = HTMLAnchorElement.prototype.click;

    HTMLAnchorElement.prototype.click = function recordClick(this: HTMLAnchorElement): void {
      clicked.push(`${this.download} ${this.getAttribute('href') ?? ''}`);
    }; // End of function recordClick.

    try {
      saveHtmlFile('<p>report</p>', 'candor-plan-report.html', {
        document,
        createObjectUrl: (blob: Blob): string => {
          created.push(blob);

          return 'blob:candor/1';
        },
        revokeObjectUrl: (url: string): void => {
          revoked.push(url);
        },
        later: (task: () => void): void => {
          later.push(task);
        },
      });
    } finally {
      HTMLAnchorElement.prototype.click = realClick;
    }

    expect(created[0]?.type).toBe('text/html;charset=utf-8');
    expect(clicked).toEqual(['candor-plan-report.html blob:candor/1']);
    expect(document.querySelector('a[download]')).toBeNull();
    expect(document.querySelector('iframe')).toBeNull();
    expect(revoked).toEqual([]);

    later.forEach((task) => task());

    expect(revoked).toEqual(['blob:candor/1']);
  });
});
