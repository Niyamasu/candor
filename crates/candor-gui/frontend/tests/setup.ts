/**
 * Test setup: Tauri's invoke is a mock in every test (no Rust, no WebView, no network), and the
 * tree's scroll box reports a size so the virtual list draws rows in jsdom.
 */
import { vi } from 'vitest';

vi.mock('@tauri-apps/api/core', () => ({
  invoke: vi.fn(),
}));

/** The size the tree's scroll box reports (jsdom has no layout). */
const TREE_BOX = { width: 800, height: 560 };

/** Makes `clientWidth`/`clientHeight` report {@link TREE_BOX} for the tree's scroll box only. */
function defineTreeBoxSize(property: 'clientWidth' | 'clientHeight', size: number): void {
  Object.defineProperty(HTMLElement.prototype, property, {
    configurable: true,
    get(this: HTMLElement): number {
      const isTreeBox = this.classList.contains('tree-scroll');

      return isTreeBox ? size : 0;
    }, // End of getter.
  });
} // End of function defineTreeBoxSize.

/** The tree box's content height: the height of its spacer (jsdom has no layout). */
function treeContentHeight(this: HTMLElement): number {
  const isTreeBox = this.classList.contains('tree-scroll');
  const spacer = this.firstElementChild as HTMLElement | null;
  const height = spacer === null ? 0 : Number.parseFloat(spacer.style.height);

  return isTreeBox && Number.isFinite(height) ? height : 0;
} // End of function treeContentHeight.

/** True in the jsdom environment (the check-dist tests run in plain Node). */
const hasDom = typeof HTMLElement !== 'undefined';

/**
 * jsdom has no scrolling: `scrollTo` stores the offset on the element and fires `scroll`, so the
 * virtual list follows a scroll the way a WebView does.
 */
function scrollToForTests(this: Element, optionsOrX?: ScrollToOptions | number, y?: number): void {
  const isOptions = typeof optionsOrX === 'object';
  const top = isOptions ? (optionsOrX.top ?? 0) : (y ?? 0);

  Object.defineProperty(this, 'scrollTop', { configurable: true, writable: true, value: top });
  this.dispatchEvent(new Event('scroll'));
} // End of function scrollToForTests.

if (hasDom) {
  defineTreeBoxSize('clientWidth', TREE_BOX.width);
  defineTreeBoxSize('clientHeight', TREE_BOX.height);
  Object.defineProperty(HTMLElement.prototype, 'scrollHeight', { configurable: true, get: treeContentHeight });
  Element.prototype.scrollTo = scrollToForTests as Element['scrollTo'];
} // End of instruction if.
