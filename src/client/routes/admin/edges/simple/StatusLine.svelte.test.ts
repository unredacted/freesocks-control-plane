import { flushSync, mount, unmount } from 'svelte';
import { afterEach, describe, expect, test } from 'vitest';
import StatusLine from './StatusLine.svelte';
import type { StatusWords } from './statusWords';

// jsdom has no Web Animations: the facts slide open with one.
Element.prototype.animate ??= function () {
  const a = { cancel() {}, finish() {}, onfinish: null as null | (() => void), currentTime: 0 };
  queueMicrotask(() => a.onfinish?.());
  return a as never;
};

let app: ReturnType<typeof mount> | null = null;
afterEach(() => {
  if (app) unmount(app);
  app = null;
  document.body.innerHTML = '';
});

const show = (status: StatusWords) => {
  app = mount(StatusLine, { target: document.body, props: { status } });
  flushSync();
};

describe('StatusLine', () => {
  test('a headline with no facts shows as it is, with no control', () => {
    show({ headline: 'Every location for REALITY is cooling after a block.', facts: [] });
    expect(document.body.textContent?.trim()).toBe(
      'Every location for REALITY is cooling after a block.',
    );
    expect(document.querySelector('button')).toBeNull();
  });

  test('the headline opens its facts, one labelled line each', () => {
    show({
      headline: '1 address is still missing (Region A)',
      facts: [
        { label: 'Why', text: 'Nothing adds it on its own.' },
        { label: 'To fix', text: 'Add a spare there, or remove the location.' },
      ],
    });
    expect(document.body.textContent).not.toMatch(/Nothing adds it/);
    const toggle = document.querySelector('button')!;
    expect(toggle.getAttribute('aria-expanded')).toBe('false');
    toggle.click();
    flushSync();
    expect(toggle.getAttribute('aria-expanded')).toBe('true');
    const rows = [...document.querySelectorAll('dt')].map(
      (dt) => `${dt.textContent?.trim()}: ${dt.nextElementSibling?.textContent?.trim()}`,
    );
    expect(rows).toEqual([
      'Why: Nothing adds it on its own.',
      'To fix: Add a spare there, or remove the location.',
    ]);
  });
});
