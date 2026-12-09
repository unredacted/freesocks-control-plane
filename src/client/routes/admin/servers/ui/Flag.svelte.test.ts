import { flushSync, mount, unmount } from 'svelte';
import { afterEach, describe, expect, test } from 'vitest';
import Flag from './Flag.svelte';

let app: ReturnType<typeof mount> | null = null;
afterEach(() => {
  if (app) unmount(app);
  app = null;
  document.body.innerHTML = '';
});

const show = (props: Record<string, unknown>) => {
  app = mount(Flag, { target: document.body, props: props as never });
  flushSync();
  return document.querySelector('[data-slot="flag"]') as HTMLElement;
};

describe('Flag', () => {
  test('a known code draws its SVG and says the country', () => {
    const f = show({ code: 'ir' });
    expect(f.querySelector('svg rect')).not.toBeNull();
    expect(f.getAttribute('role')).toBe('img');
    expect(f.getAttribute('aria-label')).toBe('Iran');
    expect(f.dataset['code']).toBe('IR');
  });

  test('an unknown code falls back to a box with its letters, never a wrong flag', () => {
    const f = show({ code: 'zz', size: 'lg' });
    expect(f.querySelector('svg')).toBeNull();
    expect(f.textContent?.trim()).toBe('ZZ');
    expect(f.className).toContain('font-mono');
  });

  test('no code at all draws a question mark; decorative flags are hidden', () => {
    const f = show({ code: null, decorative: true });
    expect(f.textContent?.trim()).toBe('?');
    expect(f.getAttribute('aria-hidden')).toBe('true');
    expect(f.getAttribute('role')).toBeNull();
  });
});
