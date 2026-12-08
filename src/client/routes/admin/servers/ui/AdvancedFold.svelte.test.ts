import { createRawSnippet, flushSync, mount, unmount } from 'svelte';
import { afterEach, describe, expect, test } from 'vitest';
import AdvancedFold from './AdvancedFold.svelte';
import EmptyState from './EmptyState.svelte';

let app: ReturnType<typeof mount> | null = null;
afterEach(() => {
  if (app) unmount(app);
  app = null;
  document.body.innerHTML = '';
});

const fields = createRawSnippet(() => ({ render: () => '<p>Slug field</p>' }));

describe('AdvancedFold', () => {
  test('closed by default, says what changed, and opens on click', () => {
    app = mount(AdvancedFold, { target: document.body, props: { changed: 2, children: fields } });
    flushSync();
    const trigger = document.querySelector('[data-slot="advanced-fold-trigger"]') as HTMLElement;
    expect(trigger.textContent?.trim()).toBe('Advanced (2 changed)');
    expect(trigger.getAttribute('aria-expanded')).toBe('false');
    const shown = () =>
      [...document.querySelectorAll('p')].some(
        (p) => p.textContent === 'Slug field' && !p.closest('[hidden]'),
      );
    expect(shown()).toBe(false);
    trigger.click();
    flushSync();
    expect(trigger.getAttribute('aria-expanded')).toBe('true');
    expect(shown()).toBe(true);
  });
});

describe('EmptyState', () => {
  test('what is missing, what it unlocks, one button', () => {
    let clicked = 0;
    app = mount(EmptyState, {
      target: document.body,
      props: {
        title: 'No backend yet',
        body: 'Add one and FCP gives out keys from its nodes.',
        action: { label: 'Add a backend', onclick: () => clicked++ },
      },
    });
    flushSync();
    const box = document.querySelector('[data-slot="empty-state"]')!;
    expect(box.textContent).toContain('No backend yet');
    expect(box.textContent).toContain('Add one and FCP gives out keys from its nodes.');
    const buttons = box.querySelectorAll('button, a');
    expect(buttons).toHaveLength(1);
    (buttons[0] as HTMLButtonElement).click();
    expect(clicked).toBe(1);
  });
});
