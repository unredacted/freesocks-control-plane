import { flushSync, mount, unmount } from 'svelte';
import { afterEach, describe, expect, test } from 'vitest';
import CheckBars from './CheckBars.svelte';

let app: ReturnType<typeof mount> | null = null;
afterEach(() => {
  if (app) unmount(app);
  app = null;
  document.body.innerHTML = '';
});

describe('CheckBars', () => {
  test('always 48 bars, newest at the right, with one sentence for readers', () => {
    app = mount(CheckBars, {
      target: document.body,
      props: { states: ['ok', 'warn', 'bad'], axis: true },
    });
    flushSync();
    const bars = [...document.querySelectorAll('[data-slot="check-bars"] i')];
    expect(bars).toHaveLength(48);
    expect(bars.slice(-3).map((b) => b.getAttribute('data-state'))).toEqual(['ok', 'warn', 'bad']);
    expect(bars[0]?.getAttribute('data-state')).toBe('none');
    expect(document.querySelector('[role="img"]')?.getAttribute('aria-label')).toBe(
      'Last 24 hours: 1 passed, 1 failed on some networks, 1 failed, 45 not checked.',
    );
    expect(document.body.textContent).toContain('24 h ago');
  });
});
