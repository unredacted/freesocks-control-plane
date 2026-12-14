import { QueryClient } from '@tanstack/svelte-query';
import { flushSync, tick, unmount } from 'svelte';
import { afterEach, describe, expect, test, vi } from 'vitest';
import { router } from '@client/stores/router.svelte';
import { mountWithQuery } from '../../../../testing/mountWithQuery';
import FamilyPage from './FamilyPage.svelte';

/**
 * An SNI list's page and its address (docs/edges.md "Renaming a list"): a
 * rename moves the list's slug, so the page lands on the new address, and an
 * address the list had before opens it and lands on the one it has now. Both
 * replace the history entry: Back never returns to an address that only
 * redirects.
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
const detail = (slug: string, label: string, formerSlugs: string[] = []) => ({
  family: {
    id: 'f-1',
    slug,
    formerSlugs,
    label,
    target: { kind: 'static', address: 'cover.example', port: 443 },
    enabled: true,
    requireH2: false,
    network: null,
    bindings: 0,
    counts: { total: 0, ready: 0, waiting: 0, failing: 0, suspended: 0, retired: 0, burned: 0 },
  },
  curatedCountries: [],
  vantage: { enabled: false, countries: [], autoApply: false, sources: [] },
  names: [],
  bindings: [],
  suggestions: 0,
});

const answers: Record<string, unknown> = {};
const posts: Array<{ path: string; body: unknown }> = [];
const patched: Array<{ path: string; body: unknown }> = [];
const puts: Array<{ path: string; body: unknown }> = [];
let patchAnswer: () => Promise<unknown> = () => Promise.reject(new Error('no writes'));

vi.mock('@client/lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@client/lib/api')>()),
  apiClient: {
    get: (path: string) =>
      path in answers
        ? Promise.resolve(answers[path])
        : new Promise((_, reject) => setTimeout(() => reject(new Error(`no ${path}`)), 5)),
    post: (path: string, body: unknown) => {
      posts.push({ path, body });
      return path in answers
        ? Promise.resolve(answers[path])
        : Promise.reject(new Error('no writes'));
    },
    patch: (path: string, body: unknown) => {
      patched.push({ path, body });
      return patchAnswer();
    },
    put: (path: string, body: unknown) => {
      puts.push({ path, body });
      return Promise.resolve({
        country: (body as { country: string }).country,
        spread: 3,
        names: (body as { names: string[] }).names.map((n, i) => ({
          name: n,
          rank: i + 1,
          state: 'active',
        })),
      });
    },
    delete: () => Promise.reject(new Error('no writes')),
  },
}));

let app: ReturnType<typeof mountWithQuery> | null = null;
const settle = async (rounds = 12) => {
  for (let i = 0; i < rounds; i++) {
    await new Promise((r) => setTimeout(r, 0));
    await tick();
  }
  flushSync();
};

async function mount(url: string, slug: string) {
  router.navigate(url, { replace: true });
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  app = mountWithQuery(client, FamilyPage as never, { slug } as never);
  await settle();
}

afterEach(() => {
  if (app) unmount(app);
  app = null;
  document.body.innerHTML = '';
  for (const k of Object.keys(answers)) delete answers[k];
  patched.length = 0;
  posts.length = 0;
  puts.length = 0;
  patchAnswer = () => Promise.reject(new Error('no writes'));
});

const button = (label: string) =>
  [...document.querySelectorAll<HTMLElement>('button, [role="menuitem"]')].find(
    (b) => b.textContent?.trim() === label,
  )!;
/** Rename and Remove sit in the header's More menu. */
async function more(item: string) {
  button('More').dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
  await settle(3);
  button(item).click();
  await settle(3);
}

describe("an SNI list's page follows the list's slug", () => {
  test('an address the list had before lands on the one it has now, in place', async () => {
    // The server answers an old slug with the list as it is now.
    answers[`${BASE}/families/old-name`] = detail('new-name', 'New name', ['old-name']);
    const entries = history.length;
    await mount('/admin/servers/snis/lists/old-name?filter=all', 'old-name');
    expect(router.pathname).toBe('/admin/servers/snis/lists/new-name');
    // What the address carried stays, and no history entry was added.
    expect(router.search).toBe('?filter=all');
    expect(history.length).toBe(entries);
  });

  test('a discovery link follows the renamed list without losing other parameters', async () => {
    answers[`${BASE}/families/old-name`] = detail('new-name', 'New name', ['old-name']);
    await mount('/admin/servers/snis/lists/old-name?find=1&list=old-name&country=IR', 'old-name');
    expect(router.search).toBe('?find=1&list=new-name&country=IR');
  });

  test('removal in use explains how to detach each transport without offering delete', async () => {
    const data = detail('list-a', 'List A');
    answers[`${BASE}/families/list-a`] = {
      ...data,
      family: { ...data.family, bindings: 1 },
      bindings: [{ id: 'b', backendSlug: 'backend-a', inboundTag: 'FREEDOM_REALITY' }],
    };
    await mount('/admin/servers/snis/lists/list-a', 'list-a');
    await more('Remove this list');
    const dialog = document.querySelector('[role="dialog"]')!;
    expect(dialog.textContent).toContain('backend-a');
    expect(dialog.textContent).toContain('Stop managing');
    expect(button('Remove')).toBeUndefined();
    expect(button('Review transports')).toBeTruthy();
    expect(dialog.querySelector('[aria-label="Affected transports"] li')?.textContent).toContain(
      'backend-a',
    );
    button('Review transports').click();
    await settle();
    expect(document.querySelector('[role="dialog"]')).toBeNull();
  });

  test('the address it has now is left alone', async () => {
    answers[`${BASE}/families/new-name`] = detail('new-name', 'New name', ['old-name']);
    await mount('/admin/servers/snis/lists/new-name', 'new-name');
    expect(router.pathname).toBe('/admin/servers/snis/lists/new-name');
    expect(document.body.textContent).toContain('New name');
  });

  test('a rename lands on the new address, replacing this one', async () => {
    answers[`${BASE}/families/fam-a`] = detail('fam-a', 'Family A');
    await mount('/admin/servers/snis/lists/fam-a', 'fam-a');
    const entries = history.length;
    patchAnswer = () => Promise.resolve({ ok: true, slug: 'shared-cover-a' });

    await more('Rename');
    expect(document.body.textContent).toContain(
      "This page's address follows it, and the old address keeps working.",
    );
    const input = document.querySelector<HTMLInputElement>('[role="dialog"] input')!;
    input.value = 'Shared cover A';
    input.dispatchEvent(new Event('input', { bubbles: true }));
    await settle(2);
    button('Save').click();
    await settle();

    expect(patched).toEqual([
      { path: `${BASE}/families/fam-a`, body: { label: 'Shared cover A' } },
    ]);
    expect(router.pathname).toBe('/admin/servers/snis/lists/shared-cover-a');
    expect(history.length).toBe(entries);
  });

  test('a refused rename says why and stays where it is', async () => {
    answers[`${BASE}/families/fam-a`] = detail('fam-a', 'Family A');
    await mount('/admin/servers/snis/lists/fam-a', 'fam-a');
    const { ApiCallError } = await import('@client/lib/api');
    patchAnswer = () =>
      Promise.reject(
        new ApiCallError(409, { error: { code: 'edge.sni.slug_taken', message: 'x' } } as never),
      );

    await more('Rename');
    const input = document.querySelector<HTMLInputElement>('[role="dialog"] input')!;
    input.value = 'Second';
    input.dispatchEvent(new Event('input', { bubbles: true }));
    await settle(2);
    button('Save').click();
    await settle();

    expect(document.body.textContent).toContain(
      'Another SNI list has, or had, the address this name gives. Pick another name.',
    );
    expect(router.pathname).toBe('/admin/servers/snis/lists/fam-a');
  });
});

describe('a name you marked "Works in" that no port can hand out', () => {
  const stranded = {
    name: 'marked.example',
    seq: 1,
    status: 'suspended',
    qualification: 'failed',
    code: 'q_unreachable',
    tlsVersion: null,
    alpn: null,
    checkedAt: null,
    offNetwork: false,
    useAnyway: null,
    blockedIn: [],
    provenIn: ['AA'],
    operatorProvenIn: ['AA'],
    suspectIn: [],
    probeMarkedIn: [],
    vantage: [],
    onLists: [],
    preferredIn: [],
    delivery: { state: 'failing', inUseOn: 0, nodes: 1, onNode: false },
  };

  test('is under Action needed, says why, and offers "Find a list for it"', async () => {
    answers[`${BASE}/families/fam-a`] = { ...detail('fam-a', 'Family A'), names: [stranded] };
    await mount('/admin/servers/snis/lists/fam-a', 'fam-a');
    const card = document.querySelector('section[aria-labelledby]')!;
    expect(card.textContent?.replace(/\s+/g, ' ')).toContain('Action needed 1');
    expect(card.textContent).toContain('but no member gets it');
    [...card.querySelectorAll('button')].find((b) => b.getAttribute('aria-expanded'))!.click();
    await settle(3);
    expect(document.body.textContent).toContain(
      'You marked it works in AA, but no member gets it: this list’s cover site refuses it.',
    );
    expect(button('Find a list for it')).toBeTruthy();
    // The sample render sits on the page too, folded.
    expect(document.body.textContent).toContain('What a member gets');
  });

  test('a name served by its cover site raises nothing', async () => {
    answers[`${BASE}/families/fam-a`] = {
      ...detail('fam-a', 'Family A'),
      names: [
        {
          ...stranded,
          status: 'active',
          qualification: 'ok',
          code: null,
          delivery: { state: 'in_use', inUseOn: 1, nodes: 1, onNode: true },
        },
      ],
    };
    await mount('/admin/servers/snis/lists/fam-a', 'fam-a');
    expect(document.body.textContent).not.toContain('no member gets it');
    expect(button('Find a list for it')).toBeUndefined();
  });
});

describe('its SNIs, and its pill', () => {
  const sni = (name: string, over: Record<string, unknown> = {}) => ({
    name,
    seq: 1,
    status: 'active',
    qualification: 'ok',
    code: null,
    tlsVersion: null,
    alpn: null,
    checkedAt: null,
    offNetwork: false,
    useAnyway: null,
    blockedIn: [],
    provenIn: [],
    operatorProvenIn: [],
    suspectIn: [],
    probeMarkedIn: [],
    vantage: [],
    onLists: [],
    preferredIn: [],
    delivery: { state: 'in_use', inUseOn: 1, nodes: 1, onNode: true },
    ...over,
  });

  test('SNI delivery distinguishes mixed, partial and unknown backend use', async () => {
    const data = detail('fam-a', 'Shared list');
    answers[`${BASE}/config`] = { config: { enabled: true, curatedCountries: [] } };
    answers[`${BASE}/families`] = { families: [data.family] };
    const bindings = ['a', 'a', 'b'].map((backendSlug, i) => ({
      id: String(i),
      backendSlug,
      inboundTag: 'SAME_TAG',
    }));
    const delivery = (counts: number[]) => ({
      delivery: {
        state: 'waiting_test',
        inUseOn: counts.reduce((a, b) => a + b, 0),
        nodes: 6,
        onNode: true,
        ports: bindings.map((b, i) => ({
          bindingId: b.id,
          backendSlug: b.backendSlug,
          tag: b.inboundTag,
          state: 'waiting_test',
          inUseOn: counts[i],
          nodes: 2,
        })),
      },
    });
    answers[`${BASE}/families/fam-a`] = {
      ...data,
      family: { ...data.family, bindings: bindings.length },
      bindings,
      names: [
        sni('some.example', delivery([1, 1, 0])),
        sni('all.example', delivery([1, 0, 1])),
        sni('none.example', delivery([0, 0, 0])),
        sni('unknown.example'),
      ],
    };
    await mount('/admin/servers/snis/lists/fam-a', 'fam-a');
    const cell = (name: string) =>
      button(name).closest('[role="row"]')!.querySelectorAll('[role="cell"]')[2]!;
    expect(cell('some.example').querySelector('button')?.textContent?.trim()).toBe('a');
    expect(cell('all.example').textContent).toContain('a, b');
    expect(cell('none.example').textContent).toContain('None');
    expect(cell('unknown.example').textContent).toContain('Unknown');
    cell('some.example').querySelector('button')!.click();
    await settle();
    expect(router.searchParams.get('sni')).toBe('some.example');
    expect(document.querySelectorAll('[aria-label="Transports"] li')).toHaveLength(3);
  });

  test('search includes names beyond the current page and survives opening a sheet', async () => {
    answers[`${BASE}/families/fam-a`] = {
      ...detail('fam-a', 'Shared list'),
      names: Array.from({ length: 60 }, (_, i) => sni(`name-${i}.example`)),
    };
    await mount('/admin/servers/snis/lists/fam-a', 'fam-a');
    const names = () => document.querySelectorAll('[data-sni-name]');
    expect(names()).toHaveLength(12);
    const first = names()[0]!.textContent;
    document.querySelector<HTMLButtonElement>('[aria-label="Next SNIs"]')!.click();
    await settle();
    expect(names()).toHaveLength(12);
    expect(names()[0]!.textContent).not.toBe(first);
    const search = document.querySelector<HTMLInputElement>('[aria-label="Filter SNIs"]')!;
    search.value = 'NAME-59';
    search.dispatchEvent(new Event('input', { bubbles: true }));
    await settle();
    expect(names()).toHaveLength(1);
    button('name-59.example').click();
    await settle();
    document.querySelector<HTMLButtonElement>('[data-slot="sheet-close"]')!.click();
    await settle();
    expect(names()).toHaveLength(1);
    expect(search.value).toBe('NAME-59');
    search.value = 'missing';
    search.dispatchEvent(new Event('input', { bubbles: true }));
    await settle();
    expect(names()).toHaveLength(0);
    button('Clear filter').click();
    await settle();
    expect(names()).toHaveLength(12);
  });

  test('the pill and the Unavailable chip count the same SNIs', async () => {
    const data = detail('fam-a', 'Family A');
    answers[`${BASE}/families/fam-a`] = {
      ...data,
      // In use: an unused list's pill says "Not used" first.
      family: { ...data.family, bindings: 1 },
      bindings: [{ id: 'b', backendSlug: 'backend-a', inboundTag: 'FREEDOM_REALITY' }],
      names: [
        sni('a.example'),
        sni('b.example'),
        sni('gone.example', { status: 'burned' }),
        sni('off.example', { offNetwork: true }),
      ],
    };
    await mount('/admin/servers/snis/lists/fam-a', 'fam-a');
    const text = document.body.textContent?.replace(/\s+/g, ' ') ?? '';
    expect(text).toContain('2 unavailable');
    const chip = button('Unavailable2') ?? button('Unavailable 2');
    expect(chip).toBeTruthy();
    chip.click();
    await settle(3);
    const shown = [
      ...document.querySelectorAll('[role="table"] [role="rowgroup"] > [role="row"]'),
    ].map((r) => r.querySelector('button')?.textContent?.trim());
    expect(shown).toEqual(['gone.example', 'off.example']);
    button('off.example').click();
    await settle();
    expect(router.pathname).toBe('/admin/servers/snis/lists/fam-a');
    expect(router.searchParams.get('sni')).toBe('off.example');
    document.querySelector<HTMLButtonElement>('[data-slot="sheet-close"]')!.click();
    await settle();
    expect(router.searchParams.has('sni')).toBe(false);
    expect(document.querySelectorAll('[role="rowgroup"] > [role="row"]')).toHaveLength(2);
  });
});

describe('a name preferred in a country where it is blocked', () => {
  test('"Stop preferring it in IR" takes it out of that country\'s order', async () => {
    const blocked = {
      name: 'gone.example',
      seq: 1,
      status: 'active',
      qualification: 'ok',
      code: null,
      tlsVersion: 'TLSv1.3',
      alpn: 'h2',
      checkedAt: null,
      offNetwork: false,
      useAnyway: null,
      blockedIn: ['IR'],
      provenIn: [],
      operatorProvenIn: [],
      suspectIn: [],
      probeMarkedIn: [],
      vantage: [],
      onLists: [],
      preferredIn: [],
      delivery: { state: 'in_use', inUseOn: 1, nodes: 1, onNode: true },
    };
    const d = { ...detail('fam-a', 'Family A'), names: [blocked], curatedCountries: ['IR'] };
    answers[`${BASE}/config`] = { config: { enabled: true, curatedCountries: ['IR'] } };
    answers[`${BASE}/families`] = { families: [d.family] };
    answers[`${BASE}/families/fam-a`] = d;
    answers[`${BASE}/preferences?country=IR`] = {
      country: 'IR',
      spread: 3,
      names: [
        { name: 'kept.example', rank: 1, state: 'active' },
        { name: 'gone.example', rank: 2, state: 'blocked_there' },
      ],
    };
    await mount('/admin/servers/snis/lists/fam-a', 'fam-a');
    const card = document.querySelector('section[aria-labelledby]')!;
    expect(card.textContent).toContain('Preferred in Iran, but blocked there');
    [...card.querySelectorAll('button')].find((b) => b.getAttribute('aria-expanded'))!.click();
    await settle(3);
    button('Stop preferring it in IR').click();
    await settle();
    expect(puts).toEqual([
      { path: `${BASE}/preferences`, body: { country: 'IR', names: ['kept.example'] } },
    ]);
    // It did not just open the SNI's sheet.
    expect(router.search).not.toContain('sni=');
  });
});

describe('backend attachments on a shared list', () => {
  const page = '/admin/servers/snis/lists/fam-a';
  const servers = '/api/v1/admin/servers';
  const tag = 'SHARED_REALITY';
  const portRows = () => [
    ...document.querySelectorAll<HTMLButtonElement>(
      'ul[aria-label="Connected transports"] > li > button',
    ),
  ];
  const choose = async (select: HTMLSelectElement, value: string) => {
    select.value = value;
    select.dispatchEvent(new Event('change', { bubbles: true }));
    await settle();
  };

  test('same tag on multiple profiles and backends shows distinct nodes and scoped actions', async () => {
    const data = detail('fam-a', 'Shared list');
    const bindings = ['a', 'a', 'b', 'c', 'd', 'e'].map((backendSlug, i) => ({
      id: String(i),
      backendSlug,
      inboundTag: tag,
      profileUuid: `p-${i}`,
    }));
    answers[`${BASE}/families/fam-a`] = {
      ...data,
      family: {
        ...data.family,
        bindings: bindings.length,
        target: { ...data.family.target, kind: 'sni-router' },
      },
      bindings,
    };
    for (const slug of ['a', 'b', 'c', 'd', 'e']) {
      answers[`${servers}/${slug}/tree`] = {
        instance: { name: `Backend ${slug.toUpperCase()}` },
        nodes: [],
      };
      answers[`${BASE}/transports?backend=${slug}`] = {
        switches: {
          names: true,
          backendSetUp: true,
          backendChanges: true,
          findNames: false,
          autoTest: 'off',
        },
        transports: bindings
          .filter((b) => b.backendSlug === slug)
          .reverse()
          .map((b) => ({
            transportUuid: `transport-${b.id}`,
            tag,
            profileName: `Profile ${b.id}`,
            profileUuid: b.profileUuid,
            port: 443,
            listed: 1,
            list: {
              slug: 'fam-a',
              label: 'Shared list',
              enabled: true,
              bindingId: b.id,
              counts: { inUse: 1, toSend: 0, waitingTest: 0, checking: 0 },
              suggestions: 0,
            },
            profileNodes: [
              { nodeUuid: b.profileUuid, name: `Node ${b.id}` },
              { nodeUuid: 'other', name: 'Other node' },
            ],
            nodes: [
              {
                relaySlug: `relay-${b.id}`,
                nodeUuid: b.profileUuid,
                nodeName: `Node ${b.id}`,
                serving: true,
                inUse: 1,
                waitingTest: 0,
              },
            ],
            send: null,
          })),
      };
    }
    answers[`${BASE}/bindings/5/router`] = { enabled: true, state: 'off', nodes: [] };
    await mount(page, 'fam-a');
    expect(portRows()).toHaveLength(5);
    expect(portRows()[0]?.textContent).toContain('Backend A');
    expect(portRows()[0]?.textContent).toContain('Profile 0');
    expect(portRows()[0]?.textContent).toContain('Node 0');
    expect(portRows()[1]?.textContent).toContain('Node 1');
    expect(document.querySelector('[aria-label="More SNI actions"]')).toBeNull();
    await choose(
      document.querySelector<HTMLSelectElement>('[aria-label="Filter transports by backend"]')!,
      'e',
    );
    expect(portRows()).toHaveLength(1);
    expect(portRows()[0]?.textContent).toContain('Backend E');
    portRows()[0]!.click();
    await settle();
    expect(
      document.querySelector('[href="/admin/servers/nodes/p-5?backend=e"]')?.textContent,
    ).toContain('Node 5');
    expect(
      document.querySelector('[href="/admin/servers/nodes/other?backend=e"]')?.textContent,
    ).toContain('Other node');
    expect(
      document.querySelector('[href="/admin/servers/settings/backends?backend=e"]'),
    ).toBeTruthy();
    button('Turn the router on').click();
    await settle();
    expect(document.querySelector('[role="alertdialog"]')?.textContent).toContain(
      'e · Shared REALITY · Profile 5',
    );
    button('Cancel').click();
    await settle();
    expect(posts).toHaveLength(0);
    await more('Remove this list');
    button('Review transports').click();
    await settle();
    expect(portRows()).toHaveLength(6);
  });

  test('a failed read and a missing transport have distinct recovery actions', async () => {
    const data = detail('fam-a', 'Shared list');
    answers[`${BASE}/families/fam-a`] = {
      ...data,
      family: { ...data.family, bindings: 2 },
      bindings: ['a', 'b'].map((backendSlug) => ({
        backendSlug,
        id: backendSlug,
        inboundTag: tag,
      })),
    };
    answers[`${BASE}/transports?backend=b`] = { transports: [] };
    await mount(page, 'fam-a');
    const [failed, missing] = portRows();
    failed!.click();
    missing!.click();
    await settle();
    expect(failed?.textContent).toContain('Read failed');
    expect(failed?.parentElement?.textContent).toContain('Retry');
    expect(failed?.parentElement?.textContent).not.toContain('Stop managing');
    expect(missing?.textContent).toContain('Transport missing');
    expect(missing?.parentElement?.textContent).toContain('Stop managing');
  });

  test('changing backend clears the previous choice even with identical tags and UUIDs', async () => {
    answers[`${BASE}/families/fam-a`] = detail('fam-a', 'Shared list');
    answers[`${servers}/summary`] = {
      instances: ['a', 'b'].map((slug) => ({ slug, name: `Backend ${slug}`, observable: true })),
    };
    for (const slug of ['a', 'b']) {
      answers[`${servers}/${slug}/tree`] = {
        profiles: [
          {
            name: `Profile ${slug}`,
            transports: [
              {
                tag,
                transportUuid: 'same',
                security: 'reality',
                port: 443,
                serverNames: ['one.example'],
              },
            ],
          },
        ],
      };
    }
    answers[`${BASE}/families/fam-a/bind`] = { id: 'new' };
    await mount(page, 'fam-a');
    button('Attach transport').click();
    await settle();
    const [backend, transport] = document.querySelectorAll<HTMLSelectElement>('form select');
    await choose(backend!, 'a');
    await choose(transport!, 'same');
    expect((button('Attach') as HTMLButtonElement).disabled).toBe(false);
    await choose(backend!, 'b');
    expect((button('Attach') as HTMLButtonElement).disabled).toBe(true);
    expect(transport?.textContent).toContain('Profile b');
    await choose(transport!, 'same');
    button('Attach').click();
    await settle();
    expect(posts).toEqual([
      {
        path: `${BASE}/families/fam-a/bind`,
        body: { backendSlug: 'b', transportTag: tag, transportUuid: 'same', takeNames: true },
      },
    ]);
  });
});
