/**
 * Component tests (`*.svelte.test.ts`): each test ends with the body as it
 * found it.
 *
 * A bits-ui dialog locks the page's scroll by styling `document.body`, and
 * after the last one closes or unmounts it puts that style back on a timer. A
 * timer still waiting when the file's DOM is torn down fires into no
 * `document` and fails the whole run with an unhandled error (whenever the
 * worker outlives the DOM, so only on a slow runner). This afterEach runs
 * after the test file's own (hooks run in reverse), once the test has
 * unmounted what it mounted, and waits for that restore.
 */
import { afterEach, beforeEach, expect, vi } from 'vitest';

let bodyStyle = '';

beforeEach(() => {
  bodyStyle = document.body.getAttribute('style') ?? '';
});

afterEach(async () => {
  await vi.waitFor(() =>
    expect(
      document.body.getAttribute('style') ?? '',
      'the body is still styled by an open dialog: unmount what the test mounted',
    ).toBe(bodyStyle),
  );
});

/**
 * jsdom has no `window.matchMedia`, and `svelte/motion` (the picker's reduced-
 * motion check) calls it as soon as a component that imports it loads, so a
 * test that renders such a component without its own stub fails before its
 * first test. Default: reduced motion ON (no animation needs the Web
 * Animations API jsdom lacks), every other query false. A test file's own
 * stub (assigned in its `vi.hoisted`, after this file) replaces it.
 */
if (typeof window !== 'undefined' && typeof window.matchMedia !== 'function') {
  window.matchMedia = ((query: string) => ({
    matches: /prefers-reduced-motion:\s*reduce/.test(query),
    media: query,
    onchange: null,
    addEventListener: () => {},
    removeEventListener: () => {},
    addListener: () => {},
    removeListener: () => {},
    dispatchEvent: () => false,
  })) as unknown as typeof window.matchMedia;
}
