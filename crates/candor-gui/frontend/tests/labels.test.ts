import { describe, expect, it } from 'vitest';
import { ref } from 'vue';
import { parse } from 'vue/compiler-sfc';

import guiFtl from '../../../../i18n/en-US/gui.ftl?raw';
import { createLookup, isLabelId, LABEL_IDS } from '../src/labels';
import { LABELS } from './fixtures';

/** Every .vue source of the app. */
const COMPONENT_SOURCES: Record<string, string> = import.meta.glob('../src/**/*.vue', {
  query: '?raw',
  import: 'default',
  eager: true,
});

/** Attributes whose text a user or a screen reader gets. */
const TEXT_ATTRIBUTES: readonly string[] = ['aria-label', 'aria-description', 'title', 'placeholder', 'alt'];

/** The message ids defined at column 0 of a Fluent file. */
function definedIds(source: string): Set<string> {
  const ids = source
    .split(/\r?\n/u)
    .filter((line) => /^[a-z]/u.test(line))
    .map((line) => line.split('=')[0]?.trim() ?? '');

  return new Set(ids);
} // End of function definedIds.

/** A template AST node, as far as this test reads it. */
interface TemplateNode {
  readonly type: number;
  readonly content?: unknown;
  readonly tag?: string;
  readonly props?: ReadonlyArray<{ readonly type: number; readonly name: string; readonly value?: { readonly content: string } }>;
  readonly children?: readonly TemplateNode[];
}

/** Collects the static text (text nodes and text attributes) of a template, recursively. */
function staticTexts(node: TemplateNode, found: string[]): string[] {
  const isText = node.type === 2 && typeof node.content === 'string';

  if (isText) {
    found.push(String(node.content));
  } // End of instruction if.

  for (const prop of node.props ?? []) {
    const isStaticTextAttribute = prop.type === 6 && TEXT_ATTRIBUTES.includes(prop.name);

    if (isStaticTextAttribute) {
      found.push(prop.value?.content ?? '');
    } // End of instruction if.
  } // End of instruction for.

  for (const child of node.children ?? []) {
    staticTexts(child, found);
  } // End of instruction for.

  return found;
} // End of function staticTexts.

describe('labels', () => {
  it('lists every label id once', () => {
    expect(new Set(LABEL_IDS).size).toBe(LABEL_IDS.length);
  });

  it('finds every label id in i18n/en-US/gui.ftl', () => {
    const defined = definedIds(guiFtl);
    const missing = LABEL_IDS.filter((id) => !defined.has(id));

    expect(missing).toEqual([]);
  });

  it('shows the id, never an empty name, when a label is missing', () => {
    const lookup = createLookup(ref({ 'gui-nav-undo': 'Undo', 'gui-nav-recover': '' }));

    expect(lookup('gui-nav-undo')).toBe('Undo');
    expect(lookup('gui-nav-recover')).toBe('gui-nav-recover');
    expect(lookup('gui-nav-about')).toBe('gui-nav-about');
  });

  it('recognises its own ids only', () => {
    expect(isLabelId('gui-nav-storage')).toBe(true);
    expect(isLabelId('gui-error-no-scan')).toBe(false);
  });

  it('has a fixture text for every id', () => {
    expect(Object.keys(LABELS).sort()).toEqual([...LABEL_IDS].sort());
  });

  it('keeps every component template free of literal words', () => {
    const offenders: string[] = [];

    for (const [file, source] of Object.entries(COMPONENT_SOURCES)) {
      const template = parse(source).descriptor.template;
      const texts = template === null ? [] : staticTexts(template.ast as unknown as TemplateNode, []);

      for (const text of texts) {
        const hasWord = /\p{L}/u.test(text);

        if (hasWord) {
          offenders.push(`${file}: ${text.trim()}`);
        } // End of instruction if.
      } // End of instruction for.
    } // End of instruction for.

    expect(Object.keys(COMPONENT_SOURCES).length).toBeGreaterThanOrEqual(15);
    expect(offenders).toEqual([]);
  });
});
