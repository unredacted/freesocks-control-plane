import { createRawSnippet, flushSync, mount, unmount } from 'svelte';
import { afterEach, describe, expect, test } from 'vitest';
import ProblemRow from './ProblemRow.svelte';

let app: ReturnType<typeof mount> | null = null;
afterEach(() => {
  if (app) unmount(app);
  app = null;
  document.body.innerHTML = '';
});

const NOW = Date.UTC(2026, 11, 7, 10, 21);
const body = createRawSnippet(() => ({
  render: () =>
    '<div><p>Members in Iran lose this way in.</p><button type="button">Replace now</button></div>',
}));

const show = (props: Record<string, unknown>) => {
  app = mount(ProblemRow, { target: document.body, props: props as never });
  flushSync();
  return document.querySelector('[data-slot="problem-row"]') as HTMLElement;
};

describe('ProblemRow', () => {
  test('closed by default: tile, title, one fact and how long; the chevron opens the body', () => {
    const row = show({
      severity: 'warning',
      title: 'The CDN address is blocked in Iran',
      fact: '3 of 5 networks cannot reach it since 09:40',
      since: NOW - 41 * 60_000,
      now: NOW,
      body,
    });
    expect(row.textContent).toContain('▲');
    expect(row.textContent).toContain('Warning:');
    expect(row.textContent).toContain('for 41 min');
    expect(document.querySelector('[data-slot="problem-body"]')).toBeNull();
    const chevron = row.querySelector('button[aria-expanded]') as HTMLButtonElement;
    expect(chevron.getAttribute('aria-expanded')).toBe('false');
    chevron.click();
    flushSync();
    expect(chevron.getAttribute('aria-expanded')).toBe('true');
    expect(row.dataset['open']).toBe('true');
    const opened = document.querySelector('[data-slot="problem-body"]')!;
    expect(opened.textContent).toContain('Replace now');
    expect(opened.id).toBe(chevron.getAttribute('aria-controls'));
    chevron.click();
    flushSync();
    expect(document.querySelector('[data-slot="problem-body"]')).toBeNull();
  });

  test('starts open when asked; the text opens and closes it too', () => {
    const row = show({ severity: 'critical', title: 'Node down', body, open: true });
    expect(document.querySelector('[data-slot="problem-body"]')).not.toBeNull();
    (row.querySelector('.cursor-pointer') as HTMLElement).click();
    flushSync();
    expect(document.querySelector('[data-slot="problem-body"]')).toBeNull();
  });

  test('without a body there is nothing to open; with href the row is a link', () => {
    const row = show({
      severity: 'info',
      title: 'Spare address added',
      href: '/admin/servers/nodes/u1',
    });
    expect(row.querySelector('button[aria-expanded]')).toBeNull();
    expect(row.querySelector('a')?.getAttribute('href')).toBe('/admin/servers/nodes/u1');
  });

  test('a nested row has no tile; a grouped row shows its count', () => {
    const row = show({ severity: 'warning', title: 'Blocked addresses', count: 3, nested: true });
    expect(row.textContent).not.toContain('▲');
    expect(row.querySelector('[data-slot="count-badge"]')?.textContent?.trim()).toBe('3');
  });
});
