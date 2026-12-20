/**
 * Keyboard helpers for the roving-focus widgets (WAI-ARIA tabs pattern).
 */

/**
 * The tab a key press moves to in a horizontal tab list: ArrowLeft and ArrowRight wrap
 * around, Home and End jump to the ends.
 *
 * @param key - `KeyboardEvent.key`.
 * @param current - The focused tab's index.
 * @param count - How many tabs there are.
 * @returns The new index, or null when the key does nothing here.
 */
export function tabTargetIndex(key: string, current: number, count: number): number | null {
  const hasTabs = count > 0;

  if (!hasTabs) {
    return null;
  } // End of instruction if.

  switch (key) {
    case 'ArrowRight':
      return (current + 1) % count;
    case 'ArrowLeft':
      return (current - 1 + count) % count;
    case 'Home':
      return 0;
    case 'End':
      return count - 1;
    default:
      return null;
  } // End of instruction switch.
} // End of function tabTargetIndex.
