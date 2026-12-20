/**
 * Number formatting. Unit symbols (`B`, `KiB`, `MiB`, ...) are IEC symbols, the same in every
 * language, exactly as the CLI prints them (candor-cli `units.rs`); the number itself follows
 * the user's locale.
 */

/** IEC unit symbols, one per power of 1024. */
const UNITS: readonly string[] = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB', 'EiB'];

/** One step between two units. */
const STEP = 1024;

/**
 * Formats a byte count with a binary unit: `512 B`, `1.50 KiB`, `3.21 GiB`.
 *
 * @param bytes - A byte count (negative or non-finite values show as 0 B).
 * @returns The formatted size.
 */
export function formatBytes(bytes: number): string {
  const isCountable = Number.isFinite(bytes) && bytes > 0;
  const safeBytes = isCountable ? bytes : 0;
  const exponent = unitExponent(safeBytes);
  const scaled = safeBytes / STEP ** exponent;
  const fractionDigits = exponent === 0 ? 0 : 2;
  const number = new Intl.NumberFormat(undefined, {
    minimumFractionDigits: fractionDigits,
    maximumFractionDigits: fractionDigits,
  }).format(scaled);
  const unit: string = UNITS[exponent] ?? 'B';

  return `${number} ${unit}`;
} // End of function formatBytes.

/**
 * Formats a signed change in bytes: `+1.50 KiB`, `-512 B`, `0 B`.
 *
 * @param change - The change in bytes.
 * @returns The formatted change.
 */
export function formatSignedBytes(change: number): string {
  const isGrowth = change > 0;
  const isShrink = change < 0;
  const magnitude = formatBytes(Math.abs(change));
  const sign = isGrowth ? '+' : isShrink ? '-' : '';

  return `${sign}${magnitude}`;
} // End of function formatSignedBytes.

/**
 * Formats a count with the locale's digit grouping.
 *
 * @param count - Any count.
 * @returns The formatted count.
 */
export function formatCount(count: number): string {
  return new Intl.NumberFormat(undefined, { maximumFractionDigits: 0 }).format(count);
} // End of function formatCount.

/** The power of 1024 used to show `bytes` (0 below 1 KiB). */
function unitExponent(bytes: number): number {
  let exponent = 0;
  let remaining = bytes;
  const lastExponent = UNITS.length - 1;

  while (remaining >= STEP && exponent < lastExponent) {
    remaining /= STEP;
    exponent += 1;
  } // End of instruction while.

  return exponent;
} // End of function unitExponent.
