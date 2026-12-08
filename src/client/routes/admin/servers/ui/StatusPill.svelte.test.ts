import { flushSync, mount, unmount } from 'svelte';
import { afterEach, describe, expect, test } from 'vitest';
import StatusPill from './StatusPill.svelte';

let app: ReturnType<typeof mount> | null = null;
afterEach(() => {
  if (app) unmount(app);
  app = null;
  document.body.innerHTML = '';
});

const show = (props: Record<string, unknown>) => {
  app = mount(StatusPill, { target: document.body, props: props as never });
  flushSync();
  return document.querySelector('[data-slot="status-pill"]') as HTMLElement;
};

describe('StatusPill', () => {
  test('a dot and a word on the kind’s soft fill; readers hear the word', () => {
    const pill = show({ kind: 'warn', label: '1 warning' });
    expect(pill.dataset['kind']).toBe('warn');
    expect(pill.className).toContain('bg-warning-soft');
    expect(pill.className).toContain('text-warning');
    expect(pill.querySelector('[aria-hidden="true"]')?.textContent).toBe('');
    expect(pill.textContent?.trim()).toBe('1 warning');
  });

  test('busy turns its dot; lg is the header size', () => {
    const busy = show({ kind: 'busy', label: 'Setting up', size: 'lg' });
    expect(busy.querySelector('.animate-spin')).not.toBeNull();
    expect(busy.className).toContain('text-info');
    expect(busy.className).toContain('h-7');
  });
});
