import { QueryClient } from '@tanstack/svelte-query';
import { flushSync, tick, unmount } from 'svelte';
import { afterEach, describe, expect, test, vi } from 'vitest';
import { router } from '@client/stores/router.svelte';
import { mountWithQuery } from '../../../../testing/mountWithQuery';
import SnisPage from './SnisPage.svelte';

/**
 * The SNIs view: Action needed, a country bar, then Preferred (that
 * country's order, saved whole on every move), Usable (Prefer in each row's menu) and
 * Blocked, one pill each. A server without the order still shows the names.
 * The problem count is one number wherever it shows.
 */
vi.hoisted(() => {
  window.matchMedia ??= ((query: string) => ({
    matches: false,
    media: query,
    onchange: null,
    addEventListener() {},
    removeEventListener() {},
    addListener() {},
    removeListener() {},
    dispatchEvent: () => false,
  })) as never;
  Element.prototype.scrollIntoView ??= () => {};
  // animate:flip asks for running animations; jsdom has none.
  Element.prototype.getAnimations ??= () => [];
});

const BASE = '/api/v1/admin/edges/sni';
const name = (n: string, over: Record<string, unknown> = {}) => ({
  name: n,
  seq: 1,
  status: 'active',
  qualification: 'ok',
  code: null,
  tlsVersion: 'TLSv1.3',
  alpn: 'h2',
  checkedAt: new Date().toISOString(),
  offNetwork: false,
  useAnyway: null,
  blockedIn: [],
  provenIn: [],
  suspectIn: [],
  probeMarkedIn: [],
  vantage: [],
  onLists: [],
  preferredIn: [],
  operatorProvenIn: [],
  delivery: { state: 'in_use', inUseOn: 1, nodes: 1, onNode: true },
  ...over,
});
const family = {
  id: 'f-1',
  slug: 'list-a',
  formerSlugs: [],
  label: 'List A',
  target: { kind: 'static', address: 'cover.example', port: 443 },
  enabled: true,
  requireH2: false,
  network: null,
  bindings: 1,
  counts: { total: 5, ready: 4, waiting: 0, failing: 1, suspended: 0, retired: 0, burned: 0 },
};

const reads: string[] = [];
const answers: Record<string, unknown> = {};
const puts: Array<{ path: string; body: unknown }> = [];
let hold: Promise<void> | null = null;

vi.mock('@client/lib/api', async (importOriginal) => {
  const real = await importOriginal<typeof import('@client/lib/api')>();
  return {
    ...real,
    apiClient: {
      get: (path: string) => {
        reads.push(path);
        return path in answers
          ? Promise.resolve(answers[path])
          : new Promise((_, reject) =>
              setTimeout(
                () =>
                  reject(
                    new real.ApiCallError(404, { error: { code: 'not_found', message: path } }),
                  ),
                5,
              ),
            );
      },
      post: () => Promise.reject(new Error('no writes')),
      patch: () => Promise.reject(new Error('no writes')),
      put: (path: string, body: { country: string; names: string[] }) => {
        puts.push({ path, body });
        // The server keeps it: the next read answers the new order.
        const view = {
          country: body.country,
          spread: 3,
          names: body.names.map((n, i) => ({ name: n, rank: i + 1, state: 'active' })),
        };
        answers[`${path}?country=${body.country}`] = view;
        // A test may hold the answer back (a save still on its way).
        return hold ? hold.then(() => view) : Promise.resolve(view);
      },
      delete: () => Promise.reject(new Error('no writes')),
    },
  };
});

let app: ReturnType<typeof mountWithQuery> | null = null;
const settle = async (rounds = 12) => {
  for (let i = 0; i < rounds; i++) {
    await new Promise((r) => setTimeout(r, 0));
    await tick();
  }
  flushSync();
};

const order = (country: string, names: string[]) => ({
  country,
  spread: 3,
  names: names.map((n, i) => ({ name: n, rank: i + 1, state: 'active' })),
});

function serve(prefs: string[] | null, more: Record<string, string[]> = {}) {
  for (const [cc, names] of Object.entries(more))
    answers[`${BASE}/preferences?country=${encodeURIComponent(cc)}`] = order(cc, names);
  answers[`${BASE}/config`] = { config: { enabled: true, curatedCountries: ['IR', 'CN'] } };
  answers[`${BASE}/families`] = { families: [family] };
  answers[`${BASE}/families/list-a`] = {
    family,
    curatedCountries: ['IR', 'CN'],
    vantage: { enabled: false, countries: [], autoApply: false, sources: [] },
    names: [
      name('one.example', { provenIn: ['IR'] }),
      name('two.example'),
      name('three.example'),
      name('blocked.example', { blockedIn: ['IR'] }),
      name('stranded.example', {
        status: 'suspended',
        qualification: 'failed',
        code: 'q_cert',
        operatorProvenIn: ['IR'],
        delivery: { state: 'failing', inUseOn: 0, nodes: 1, onNode: false },
      }),
    ],
    bindings: [
      {
        id: 'b-1',
        backendSlug: 'node-a',
        profileUuid: 'p',
        inboundTag: 'FREEDOM_REALITY',
        generation: 1,
        panelConfirmedGeneration: 1,
        rolloutId: null,
      },
    ],
    suggestions: 0,
  };
  if (prefs)
    answers[`${BASE}/preferences?country=IR`] = {
      country: 'IR',
      spread: 3,
      names: prefs.map((n, i) => ({ name: n, rank: i + 1, state: 'active' })),
    };
}

async function mount(url: string) {
  router.navigate(url, { replace: true });
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  app = mountWithQuery(client, SnisPage as never, {} as never);
  await settle(20);
}

afterEach(() => {
  if (app) unmount(app);
  app = null;
  document.body.innerHTML = '';
  for (const k of Object.keys(answers)) delete answers[k];
  puts.length = 0;
  reads.length = 0;
  hold = null;
});

const buttons = (label: string) =>
  [...document.querySelectorAll('button')].filter(
    (b) => !label || b.textContent?.trim() === label || b.getAttribute('aria-label') === label,
  );
/** The SNIs of one table (its rows' first button), in order. */
const rows = (label: string) =>
  [
    ...(document
      .querySelector(`[role="table"][aria-label="${label}"]`)
      ?.querySelectorAll('[role="rowgroup"] > [role="row"]') ?? []),
  ].map((row) => {
    const name = [...row.querySelectorAll('button')].find((b) => !b.getAttribute('aria-label'));
    return name?.textContent?.trim() ?? '';
  });
const rowText = (label: string, sni: string) =>
  [
    ...(document
      .querySelector(`[role="table"][aria-label="${label}"]`)
      ?.querySelectorAll('[role="rowgroup"] > [role="row"]') ?? []),
  ]
    .find((r) => r.textContent?.includes(sni))
    ?.textContent?.replace(/\s+/g, ' ')
    .trim();

describe('the SNIs view', () => {
  test('the country bar is Everywhere and the censored countries', async () => {
    serve(null);
    await mount('/admin/servers/snis');
    const tabs = [...document.querySelectorAll('[aria-label="Country"] button')].map((t) =>
      t.textContent?.trim(),
    );
    expect(tabs).toEqual(['Everywhere', 'IR', 'CN']);
    buttons('IR')[0]!.click();
    await settle();
    expect(router.search).toBe('?country=IR');
  });

  test('a country shows its order, what is usable there, and what is blocked, one pill each', async () => {
    serve(['two.example', 'three.example']);
    await mount('/admin/servers/snis?country=IR');
    expect(rows('Preferred in Iran, in order')).toEqual(['two.example', 'three.example']);
    expect(rowText('Preferred in Iran, in order', 'two.example')).toMatch(
      /1\s?two\.example.*In use/,
    );
    expect(rows('Usable')).toEqual(['one.example']);
    // Blocked in IR, and refused by its cover site: the Blocked group, the reason as its pill.
    expect(rows('Blocked')).toEqual(['blocked.example', 'stranded.example']);
    expect(rowText('Blocked', 'blocked.example')).toContain('Blocked in IR');
    expect(rowText('Blocked', 'stranded.example')).toContain('Refused');
    // One cell per censored country: works in IR, nothing known in CN.
    expect(rowText('Usable', 'one.example')).toContain('Iran: works');
    expect(rowText('Usable', 'one.example')).toContain('China: not known');
  });

  test("a cell shows the SNI's place in that country's order", async () => {
    serve(['two.example'], { CN: ['one.example'] });
    await mount('/admin/servers/snis?country=IR');
    expect(rowText('Usable', 'one.example')).toContain('China: preferred 1st, not known');
  });

  test('moving a name saves the whole order', async () => {
    serve(['two.example', 'three.example']);
    await mount('/admin/servers/snis?country=IR');
    buttons('Move two.example down')[0]!.click();
    await settle();
    expect(puts).toEqual([
      {
        path: `${BASE}/preferences`,
        body: { country: 'IR', names: ['three.example', 'two.example'] },
      },
    ]);
    expect(rows('Preferred in Iran, in order')).toEqual(['three.example', 'two.example']);
  });

  test("Prefer, in a usable row's menu, puts the name last in the order", async () => {
    serve(['two.example']);
    await mount('/admin/servers/snis?country=IR');
    // The row itself is the name, the country cells and one pill: no bare Prefer.
    expect(rowText('Usable', 'one.example')).not.toContain('Prefer');
    buttons('More for one.example')[0]!.dispatchEvent(
      new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }),
    );
    await settle();
    const item = [...document.querySelectorAll<HTMLElement>('[role="menuitem"]')].find(
      (m) => m.textContent?.trim() === 'Prefer in Iran',
    )!;
    item.click();
    await settle();
    expect(puts).toEqual([
      {
        path: `${BASE}/preferences`,
        body: { country: 'IR', names: ['two.example', 'one.example'] },
      },
    ]);
  });

  test('a name opens its sheet, and the address says which', async () => {
    serve(['two.example']);
    await mount('/admin/servers/snis?country=IR');
    buttons('one.example')[0]!.click();
    await settle();
    expect(router.search).toBe('?country=IR&sni=one.example');
    const sheet = document.querySelector('[role="dialog"]')!;
    expect(sheet.textContent).toContain('On the list List A, cover site cover.example:443.');
    expect(sheet.textContent).toContain('Works');
    expect(sheet.textContent).toContain('Block in IR');
  });

  test('a name marked as working that no member gets is under Action needed, with its fix', async () => {
    serve(null);
    await mount('/admin/servers/snis');
    const text = document.body.textContent ?? '';
    expect(text).toContain('Marked works in Iran, but no member gets it');
    // The row opens into why, and its fix.
    const toggle = buttons('Show details: Marked works in Iran, but no member gets it')[0]!;
    toggle.click();
    await settle(3);
    expect(document.body.textContent).toContain(
      'You marked it works in IR, but no member gets it: this list’s cover site refuses it.',
    );
    expect(buttons('Find a list for it').length).toBe(1);
  });

  test('the view link counts names and Action needed counts problems', async () => {
    // Preferred in IR but blocked there, and the stranded name: two problems.
    serve(null, { IR: ['blocked.example'] });
    answers[`${BASE}/preferences?country=IR`] = {
      country: 'IR',
      spread: 3,
      names: [{ name: 'blocked.example', rank: 1, state: 'blocked_there' }],
    };
    await mount('/admin/servers/snis');
    const text = document.body.textContent?.replace(/\s+/g, ' ') ?? '';
    expect(text).not.toContain('2 to look at');
    const link = [...document.querySelectorAll('nav[aria-label="SNIs"] a')].find((a) =>
      a.textContent?.includes('SNIs'),
    )!;
    expect(link.textContent?.replace(/\s+/g, ' ').trim()).toBe('SNIs 5');
    const card = document.querySelector('section[aria-labelledby]')!;
    expect(card.textContent?.replace(/\s+/g, ' ')).toContain('Action needed 2');
    expect(card.querySelectorAll('[data-slot="problem-row"]').length).toBe(2);
  });

  test('a move made on another country while a save runs is saved too', async () => {
    serve(['two.example', 'three.example'], { CN: ['one.example', 'two.example'] });
    let release = () => {};
    hold = new Promise<void>((r) => (release = r));
    await mount('/admin/servers/snis?country=IR');
    buttons('Move two.example down')[0]!.click();
    await settle(4);
    buttons('CN')[0]!.click();
    await settle();
    buttons('Move one.example down')[0]!.click();
    await settle(4);
    expect(puts.length).toBe(1);
    release();
    await settle();
    expect(puts.map((p) => p.body)).toEqual([
      { country: 'IR', names: ['three.example', 'two.example'] },
      { country: 'CN', names: ['two.example', 'one.example'] },
    ]);
  });

  test("the sheet shows a name's place in every country's order", async () => {
    serve(null, { IR: ['one.example'], '*': [] });
    await mount('/admin/servers/snis?sni=one.example');
    const sheet = document.querySelector('[role="dialog"]')!;
    expect(sheet.textContent).toContain('preferred, number 1');
  });

  test("Prefer waits when the country's order is full", async () => {
    const full = Array.from({ length: 64 }, (_, i) => `n${i}.example`);
    serve([], { '*': full });
    await mount('/admin/servers/snis?sni=one.example');
    const prefer = buttons('Prefer everywhere')[0]!;
    expect(prefer.disabled).toBe(true);
    expect(document.body.textContent).toContain('The order for Everywhere is full (64).');
  });

  test('the SNI settings are one line away, in Settings', async () => {
    serve(null);
    await mount('/admin/servers/snis');
    const link = [...document.querySelectorAll('a')].find((a) =>
      a.textContent?.includes('SNI settings'),
    );
    expect(link?.getAttribute('href')).toBe('/admin/servers/settings/advanced?group=snis');
    // No sheet opens over the SNIs view any more.
    expect(document.querySelector('[role="dialog"]')).toBeNull();
  });

  test('Find more SNIs for one list opens on its Look step', async () => {
    serve(null);
    answers[`${BASE}/hunt`] = {
      config: { enabled: true },
      sweep: null,
      networks: [],
      families: [{ slug: 'list-a', label: 'List A', candidates: { total: 3, ready: 2 } }],
    };
    await mount('/admin/servers/snis?find=1&list=list-a');
    const dialog = document.querySelector('[role="dialog"]')!;
    expect(dialog.textContent).toContain('Step 2 of 3');
    expect(dialog.textContent).toContain('Search the cover site');
    // The rail keeps what was picked.
    expect(dialog.textContent).toContain('List A');
  });

  test('the first visit starts with a list and skips the blank network query', async () => {
    serve([]);
    answers[`${BASE}/families`] = { families: [] };
    await mount('/admin/servers/snis');
    expect(buttons('New SNI list')).toHaveLength(1);
    expect(buttons('Add SNIs')).toHaveLength(0);
    expect(reads.some((path) => path.includes('/hunt/networks/'))).toBe(false);
    buttons('New SNI list')[0]!.click();
    await settle();
    expect(document.querySelector('[role="dialog"]')).toBeTruthy();
  });

  test('filtering preferred names keeps the full order intact', async () => {
    serve(['two.example', 'three.example']);
    await mount('/admin/servers/snis?country=IR');
    const filter = document.querySelector<HTMLInputElement>('[aria-label="Filter SNIs"]')!;
    filter.value = 'THREE';
    filter.dispatchEvent(new Event('input', { bubbles: true }));
    await settle();
    expect(rows('Preferred in Iran, in order')).toEqual(['three.example']);
    expect(buttons('Move three.example up')).toHaveLength(0);
    expect(rows('Blocked')).toEqual([]);
    buttons('Clear filter')[0]!.click();
    await settle();
    expect(rows('Preferred in Iran, in order')).toEqual(['two.example', 'three.example']);
    expect(puts).toHaveLength(0);
  });

  test('discovery resolves old list links and leaves country on close', async () => {
    serve([]);
    answers[`${BASE}/families`] = { families: [{ ...family, formerSlugs: ['former'] }] };
    answers[`${BASE}/hunt`] = {
      config: { enabled: true },
      families: [{ slug: family.slug, label: family.label, candidates: { total: 0, ready: 0 } }],
      networks: [],
    };
    await mount('/admin/servers/snis?country=IR&find=1&list=former');
    expect(document.querySelector('[role="dialog"]')?.textContent).toContain('List A');
    buttons('Search now')[0]!.click();
    await settle();
    expect(buttons('Try again')).toHaveLength(1);
    buttons('Close')[0]!.click();
    await settle();
    expect(router.search).toBe('?country=IR');
  });

  test('without the SNI settings, no country view is drawn', async () => {
    serve(['two.example']);
    delete answers[`${BASE}/config`];
    await mount('/admin/servers/snis?country=IR');
    expect(document.body.textContent).toContain('The SNI settings could not be read');
    expect(document.querySelector('[aria-label="Country"]')).toBeNull();
  });
});
