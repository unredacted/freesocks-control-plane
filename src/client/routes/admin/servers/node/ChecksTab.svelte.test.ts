/**
 * The Checks tab: one matrix, worst row first and open by itself, a cell per
 * country with its bars, the row's why (networks, what to do) and nothing drawn
 * where nothing was checked.
 */
import { flushSync, mount, tick, unmount } from 'svelte';
import { afterEach, describe, expect, test, vi } from 'vitest';
import type { CheckMark } from '@shared/contracts/servers';
import ChecksTab from './ChecksTab.svelte';
import { cellOf, checkTodo, type MatrixRow } from '../lib/waysWords';

const bars = (n: number, m: CheckMark): CheckMark[] => Array(n).fill(m);

function row(tag: string, over: Partial<MatrixRow> = {}): MatrixRow {
  return {
    tag,
    name: tag,
    where: 'tcp/443',
    app: cellOf(bars(48, 'ok')),
    countries: { IR: cellOf(bars(48, 'ok')) },
    networks: { IR: null },
    addresses: [],
    todo: checkTodo({ app: null, blockedIn: [], someIn: [], fronted: true, auto: true }),
    ...over,
  };
}

let app: ReturnType<typeof mount> | null = null;
async function show(props: Record<string, unknown>): Promise<void> {
  app = mount(ChecksTab, {
    target: document.body,
    props: {
      countries: ['IR'],
      onTodo: () => {},
      note: 'note',
      empty: 'Nothing yet.',
      ...props,
    } as never,
  });
  flushSync();
  await tick();
}
afterEach(() => {
  if (app) unmount(app);
  app = null;
  document.body.innerHTML = '';
});

describe('Checks', () => {
  test('many countries use labelled rows with all readings and expandable detail', async () => {
    const countries =
      'IR RU CN TR NZ JP AU BR CA GB DE FR AR BE FI CH MX ZA GR KR PT US AE NL'.split(' ');
    const readings = Object.fromEntries(countries.map((cc) => [cc, cellOf(bars(48, 'ok'))]));
    await show({ countries, rows: [row('Transport', { countries: readings })] });
    expect(document.querySelector('[data-testid="checks-matrix"]')).toBeNull();
    expect(document.querySelectorAll('li dl dt')).toHaveLength(countries.length + 1);
    expect(document.querySelectorAll('li dl [data-slot="check-bars"]')).toHaveLength(
      countries.length + 1,
    );
    const toggle = document.querySelector<HTMLButtonElement>('li button[aria-expanded]')!;
    toggle.click();
    flushSync();
    expect(toggle.getAttribute('aria-expanded')).toBe('true');
  });

  test('the worst row opens by itself with the networks that failed and what to do', async () => {
    const onTodo = vi.fn();
    const blocked = row('WebSocket', {
      countries: { IR: cellOf([...bars(40, 'ok'), ...bars(8, 'bad')]) },
      networks: { IR: '3 of 5 checks failed · 5 networks' },
      todo: checkTodo({ app: null, blockedIn: ['IR'], someIn: [], fronted: true, auto: true }),
    });
    await show({ rows: [blocked, row('REALITY')], onTodo });
    const matrix = document.querySelector('[data-testid="checks-matrix"]')!;
    const names = [...matrix.querySelectorAll('tbody tr td:first-child b')].map(
      (b) => b.textContent,
    );
    expect(names).toEqual(['WebSocket', 'REALITY']);
    const detail = document.querySelector('[data-testid="check-country-detail"]')!;
    expect(detail.textContent).toContain('From Iran');
    expect(detail.textContent).toContain('3 of 5 checks failed · 5 networks');
    // Each cell carries its own bars.
    expect(matrix.querySelectorAll('tbody [data-slot="check-bars"]').length).toBeGreaterThanOrEqual(
      4,
    );
    const btn = [...matrix.querySelectorAll('button')].find(
      (b) => b.textContent?.trim() === 'Open its addresses',
    )!;
    btn.click();
    expect(onTodo).toHaveBeenCalledWith(blocked);
  });

  test('nothing checked: one line, no empty matrix', async () => {
    await show({
      rows: [row('REALITY', { app: cellOf(null), countries: { IR: cellOf(bars(48, 'none')) } })],
    });
    expect(document.querySelector('[data-testid="checks-matrix"]')).toBeNull();
    expect(document.body.textContent).toContain('Nothing yet.');
  });

  test('a verdict with no history shows no bars (a node added by hand)', async () => {
    await show({
      rows: [
        row('REALITY', {
          app: cellOf(null),
          countries: { IR: { verdict: { tone: 'ok', word: 'OK' }, bars: [] } },
        }),
      ],
    });
    const matrix = document.querySelector('[data-testid="checks-matrix"]')!;
    expect(matrix.textContent).toContain('OK');
    expect(matrix.querySelectorAll('[data-slot="check-bars"]')).toHaveLength(0);
    // No app check anywhere: its column is left out, not filled with "not checked".
    expect([...matrix.querySelectorAll('th')].map((t) => t.textContent?.trim())).not.toContain(
      'App check',
    );
  });
});
