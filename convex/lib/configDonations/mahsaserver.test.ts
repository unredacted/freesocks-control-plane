import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import { jsonRes, mockFetch, type Handler } from '../edges/testing/mockFetch';
import { mahsaserver } from './mahsaserver';
import { DonationError } from './types';

const TOKEN = 'test-token-0001';
const LINK =
  'vless://11111111-2222-4333-8444-555555555555@198.51.100.1:443?encryption=none#Site%20A1';
const BASE = '/backend/api/v1/config/';

beforeEach(() => vi.useFakeTimers({ shouldAdvanceTime: true, advanceTimeDelta: 1000 }));
afterEach(() => {
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

/** Run a client call to its end with the pacing skipped. */
async function run<T>(p: Promise<T>): Promise<T> {
  const settled = p.then(
    (value) => ({ value }),
    (error: unknown) => ({ error }),
  );
  await vi.runAllTimersAsync();
  const out = await settled;
  if ('error' in out) throw out.error;
  return out.value;
}
const client = (handler: Handler) => {
  const stub = mockFetch(handler);
  return { stub, api: mahsaserver.client(TOKEN) };
};
const codeOf = async (p: Promise<unknown>) => {
  try {
    await run(p);
  } catch (err) {
    expect(err).toBeInstanceOf(DonationError);
    // Whatever the platform answered, neither the link nor the token is in the error.
    expect(`${String(err)} ${JSON.stringify(err)}`).not.toMatch(/vless|11111111|test-token/);
    return (err as DonationError).code;
  }
  return 'ok';
};

describe('MahsaServer: requests', () => {
  test('create sends what its API takes, with the token and no redirect', async () => {
    const { stub, api } = client(() => jsonRes({ id: 42, hash: 'abc123' }, 201));
    expect(await run(api.create({ link: LINK, adsUrl: 't.me/name' }))).toEqual({
      id: '42',
      hash: 'abc123',
    });
    const c = stub.calls[0]!;
    expect(new URL(c.url).origin).toBe('https://www.mahsaserver.com');
    expect([c.method, c.path, c.redirect]).toEqual(['POST', BASE, 'manual']);
    expect(c.headers.authorization).toBe(`Token ${TOKEN}`);
    expect(c.body).toEqual({
      url: LINK,
      ads_url: 't.me/name',
      pool: 'mahsa',
      use_mux: false,
      use_fragment: false,
    });
  });

  test('update patches the config by id, and by hash when that is all there is', async () => {
    const { stub, api } = client(() => jsonRes({ hash: 'new' }));
    const s = { link: LINK, adsUrl: 't.me/name' };
    expect(await run(api.update({ id: '42', hash: 'old' }, s))).toEqual({ id: '42', hash: 'new' });
    await run(api.update({ id: null, hash: 'old' }, s));
    expect(stub.calls.map((c) => `${c.method} ${c.path}`)).toEqual([
      `PATCH ${BASE}42/`,
      `PATCH ${BASE}old/`,
    ]);
  });

  test('remove: one already gone is done', async () => {
    const { api } = client(
      (c) => new Response(null, { status: c.path.includes('/1/') ? 204 : 404 }),
    );
    await run(api.remove({ id: '1', hash: null }));
    await run(api.remove({ id: '2', hash: null }));
  });

  test('list walks every page; a lookup by name wants the exact name', async () => {
    const item = (i: number) => ({
      url: `vless://x@198.51.100.1:443#Site%20${i}`,
      hash: `h${i}`,
      is_active: i % 2 === 0,
      health_status_percent: '87.5%',
      num_consumed: i,
      last_xray_run: i === 0 ? null : '2026-01-01T00:00:00Z',
    });
    const { stub, api } = client((c) => {
      const q = new URLSearchParams(c.query);
      if (q.get('alias')) return jsonRes({ count: 2, results: [item(12), item(1)] });
      const from = Number(q.get('offset'));
      const results = Array.from({ length: Math.min(100, 130 - from) }, (_, i) => item(from + i));
      return jsonRes({ count: 130, results });
    });
    const all = await run(api.list());
    expect(all).toHaveLength(130);
    expect(stub.calls).toHaveLength(2);
    expect(all[0]).toMatchObject({ alias: 'Site 0', active: true, tested: false });
    expect(all[1]).toMatchObject({ hash: 'h1', active: false, healthPercent: 87.5, tested: true });
    expect(await run(api.findByAlias('Site 1'))).toMatchObject({ hash: 'h1' });
    expect(await run(api.findByAlias('Site 3'))).toBeNull();
  });

  test('calls keep a second apart', async () => {
    const at: number[] = [];
    const { api } = client(() => {
      at.push(Date.now());
      return jsonRes({ count: 3, results: [] });
    });
    expect(await run(api.check())).toEqual({ total: 3, active: 3 });
    expect(at[1]! - at[0]!).toBeGreaterThanOrEqual(1000);
  });
});

describe('MahsaServer: refusals', () => {
  const create = (res: () => Response | Promise<Response>) =>
    codeOf(client(res).api.create({ link: LINK, adsUrl: 't.me/name' }));

  test('each answer becomes one code, its text left behind', async () => {
    expect(await create(() => jsonRes({ detail: `Invalid token ${LINK}` }, 401))).toBe('auth');
    expect(await create(() => jsonRes({ detail: 'no' }, 403))).toBe('auth');
    expect(await create(() => jsonRes({ url: [`bad link ${LINK}`] }, 400))).toBe('rejected');
    expect(
      await create(() => jsonRes({ detail: 'New donors can submit up to 5 configs' }, 400)),
    ).toBe('quota');
    expect(
      await create(() => jsonRes({ url: ['same config with different alias exists'] }, 400)),
    ).toBe('duplicate');
    expect(await create(() => new Response('oops', { status: 502 }))).toBe('unreachable');
    expect(await create(() => new Response(null, { status: 302 }))).toBe('unreachable');
    expect(await create(() => new Response('<html>', { status: 200 }))).toBe('unreachable');
    expect(await create(() => Promise.reject(new Error(LINK)))).toBe('unreachable');
  });

  test('a 429 says how long to wait: its header, its words, else half a minute', async () => {
    const wait = async (res: () => Response) => {
      try {
        await run(client(res).api.check());
      } catch (err) {
        return (err as DonationError).retryAfterMs;
      }
    };
    const headers = { 'retry-after': '120' };
    expect(await wait(() => new Response('', { status: 429, headers }))).toBe(121_000);
    expect(await wait(() => jsonRes({ detail: 'Expected available in 7 seconds.' }, 429))).toBe(
      8_000,
    );
    expect(await wait(() => jsonRes({}, 429))).toBe(30_000);
  });

  test('an answer that is no list is never read as an empty one', async () => {
    expect(await codeOf(client(() => jsonRes({ detail: 'x' })).api.list())).toBe('unreachable');
    expect(await codeOf(client(() => jsonRes([])).api.findByAlias('a'))).toBe('unreachable');
  });
});
