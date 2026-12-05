import { QueryClient } from '@tanstack/svelte-query';
import { flushSync, tick, unmount } from 'svelte';
import { afterEach, describe, expect, test, vi } from 'vitest';
import { router } from '@client/stores/router.svelte';
import { mountWithQuery } from '../../../../testing/mountWithQuery';
import SnisPage from './SnisPage.svelte';

/**
 * The SNIs page: a country bar, then Preferred (that country's order, saved
 * whole on every move), Usable (with Prefer) and Not usable (folded, one
 * word each). A server without the order still shows the names.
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
  counts: { total: 4, ready: 3, waiting: 0, failing: 1, suspended: 0, retired: 0, burned: 0 },
};

const answers: Record<string, unknown> = {};
const puts: Array<{ path: string; body: unknown }> = [];
let hold: Promise<void> | null = null;

vi.mock('@client/lib/api', async (importOriginal) => {
  const real = await importOriginal<typeof import('@client/lib/api')>();
  return {
    ...real,
    apiClient: {
      get: (path: string) =>
        path in answers
          ? Promise.resolve(answers[path])
          : new Promise((_, reject) =>
              setTimeout(
                () =>
                  reject(
                    new real.ApiCallError(404, { error: { code: 'not_found', message: path } }),
                  ),
                5,
              ),
            ),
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
  hold = null;
});

const buttons = (label: string) =>
  [...document.querySelectorAll('button')].filter(
    (b) => !label || b.textContent?.trim() === label || b.getAttribute('aria-label') === label,
  );
const list = (label: string) =>
  [
    ...(document.querySelector(`[aria-label="${label}"]`)?.querySelectorAll(':scope > li') ?? []),
  ].map((li) => li.querySelector('button')?.textContent?.trim() ?? '');

describe('the SNIs page', () => {
  test('the country bar is Everywhere and the censored countries', async () => {
    serve(null);
    await mount('/admin/servers/snis');
    const tabs = [...document.querySelectorAll('[role="tab"]')].map((t) => t.textContent?.trim());
    expect(tabs).toEqual(['Everywhere', 'IR', 'CN']);
    buttons('IR')[0]!.click();
    await settle();
    expect(router.search).toBe('?country=IR');
  });

  test('a country shows its order, what is usable there, and the rest folded', async () => {
    serve(['two.example', 'three.example']);
    await mount('/admin/servers/snis?country=IR');
    const preferred = [...document.querySelectorAll('[aria-label="Preferred, in order"] > li')].map(
      (li) => li.textContent?.replace(/\s+/g, ' ').trim(),
    );
    expect(preferred[0]).toMatch(/^1 two\.example In use/);
    expect(preferred[1]).toMatch(/^2 three\.example In use/);
    expect(list('Usable')).toEqual(['one.example']);
    // Blocked in IR: under Not usable, with its one word.
    expect(document.body.textContent).toContain('Blocked 1');
    const fold = buttons('').find((b) => b.textContent?.includes('Not usable'));
    expect(fold?.getAttribute('aria-expanded')).toBe('false');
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
    const after = [...document.querySelectorAll('[aria-label="Preferred, in order"] > li')].map(
      (li) => li.querySelectorAll('button')[0]?.textContent?.trim(),
    );
    expect(after).toEqual(['three.example', 'two.example']);
  });

  test('Prefer puts a usable name last in the order', async () => {
    serve(['two.example']);
    await mount('/admin/servers/snis?country=IR');
    buttons('Prefer one.example in IR')[0]!.click();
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

  test('a name marked as working that no member gets says so, and offers a list for it', async () => {
    serve(null);
    await mount('/admin/servers/snis?country=IR&sni=stranded.example');
    const sheet = document.querySelector('[role="dialog"]')!;
    expect(sheet.textContent).toContain('You marked it works in IR, but no member gets it');
    expect(buttons('Find a list for it').length).toBe(1);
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

  test('without the SNI settings, no country view is drawn', async () => {
    serve(['two.example']);
    delete answers[`${BASE}/config`];
    await mount('/admin/servers/snis?country=IR');
    expect(document.body.textContent).toContain('The SNI settings could not be read');
    expect(document.querySelector('[role="tablist"]')).toBeNull();
  });
});
