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

  test('decorative flags are hidden from screen readers', () => {
    const f = show({ code: 'ru', decorative: true });
    expect(f.getAttribute('aria-hidden')).toBe('true');
    expect(f.getAttribute('role')).toBeNull();
  });

  test.each([null, undefined, '', 'XX', 'xx'])(
    'no country (%j) draws nothing: an empty space of the same size, no tile, no letters',
    (code) => {
      const f = show({ code, size: 'md' });
      expect(f.textContent?.trim()).toBe('');
      expect(f.querySelector('svg')).toBeNull();
      expect(f.className).not.toContain('bg-muted');
      expect(f.className).toContain('w-[22px]');
      expect(f.getAttribute('aria-hidden')).toBe('true');
      expect(f.getAttribute('role')).toBeNull();
      expect(f.dataset['code']).toBe('');
    },
  );
});
