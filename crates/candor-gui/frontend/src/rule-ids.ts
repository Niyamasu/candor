/**
 * Rule ids typed into a text field (Cleaning and Schedule pages).
 */

/**
 * The rule ids typed, split on spaces and commas, without repeats, in typed order.
 *
 * @param text - The field's text.
 * @returns The ids; empty when nothing was typed.
 */
export function parseRuleIds(text: string): string[] {
  const parts: string[] = text.split(/[\s,]+/u).filter((part: string) => part !== '');

  return [...new Set(parts)];
} // End of function parseRuleIds.
