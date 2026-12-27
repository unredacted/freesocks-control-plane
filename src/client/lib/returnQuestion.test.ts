import { readFileSync } from 'node:fs';
import { afterEach, describe, expect, test, vi } from 'vitest';
import { RETURN_ANSWERS, RETURN_QUESTION_LOCALES } from '@shared/contracts/returnQuestion';
import { sendReturnCount, shouldAskReturning, shuffledAnswers } from './returnQuestion';

const { prepareOutbound, invalidateEpoch } = vi.hoisted(() => ({
  prepareOutbound: vi.fn(),
  invalidateEpoch: vi.fn(),
}));
vi.mock('./hpke', () => ({ prepareOutbound, invalidateEpoch }));

const NOW = Date.parse('2026-12-27T12:00:00Z');
const DAY = 86_400_000;
const idle = Array.from({ length: 31 }, () => 0);

const base: Parameters<typeof shouldAskReturning>[0] = {
  enabled: true,
  canSeal: true,
  locale: 'en',
  status: 'active',
  issuedAt: new Date(NOW - 40 * DAY).toISOString(),
  points: idle,
  lastAsked: null,
  now: NOW,
};
const ask = (o: Partial<typeof base>) => shouldAskReturning({ ...base, ...o });

describe('who is asked', () => {
  test('a working key, two weeks old or more, unused for two weeks', () => {
    expect(ask({})).toBe(true);
    // Used before that: a member who stopped, not only one who never connected.
    expect(ask({ points: [...Array(17).fill(5_000), ...Array(14).fill(0)] })).toBe(true);
    expect(ask({ issuedAt: new Date(NOW - 14 * DAY).toISOString() })).toBe(true);
  });

  test.each([
    ['the switch is off', { enabled: false }],
    ['an older server', { enabled: undefined }],
    ['a build that cannot seal', { canSeal: false }],
    ['a language with no approved text', { locale: 'xx' }],
    ['a key over its limit', { status: 'limited' }],
    ['a key switched off', { status: 'disabled' }],
    ['a key whose state is unknown', { status: 'unknown' }],
    ['a new key', { issuedAt: new Date(NOW - 13 * DAY).toISOString() }],
    ['no issue date', { issuedAt: undefined }],
    ['a broken issue date', { issuedAt: 'soon' }],
    ['used 14 days ago', { points: [...Array(17).fill(0), 1, ...Array(13).fill(0)] }],
    ['used today', { points: [...Array(30).fill(0), 1] }],
    ['usage that could not be read', { points: null }],
    ['usage not loaded', { points: undefined }],
    ['an empty series', { points: [] }],
    ['a series shorter than two weeks', { points: Array(13).fill(0) }],
    ['asked 89 days ago', { lastAsked: '2026-09-29' }],
    ['a browser that keeps nothing', { lastAsked: undefined }],
  ] as [string, Partial<typeof base>][])('not asked: %s', (_name, o) => {
    expect(ask(o)).toBe(false);
  });

  test('asked again after 90 days', () => {
    expect(ask({ lastAsked: '2026-09-28' })).toBe(true);
  });
});

test('the order is shuffled, every answer once, "other" last', () => {
  const firsts = new Set<string>();
  for (let i = 0; i < 200; i++) {
    const order = shuffledAnswers();
    expect([...order].sort()).toEqual([...RETURN_ANSWERS].sort());
    expect(order.at(-1)).toBe('other');
    firsts.add(order[0]!);
  }
  expect(firsts.size).toBe(RETURN_ANSWERS.length - 1);
});

test('every language the card may show in has every line of it', () => {
  type Tree = { [k: string]: string | Tree };
  const paths = (o: Tree, at = ''): string[] =>
    Object.entries(o).flatMap(([k, v]) =>
      typeof v === 'string' ? (v.trim() ? [at + k] : []) : paths(v, `${at}${k}.`),
    );
  const load = (l: string) =>
    (JSON.parse(readFileSync(`messages/${l}.json`, 'utf8')) as Record<string, Tree>)
      .returnQuestion ?? {};
  const wanted = paths(load('en')).sort();
  expect(wanted).toHaveLength(17);
  for (const locale of RETURN_QUESTION_LOCALES)
    expect(paths(load(locale)).sort(), locale).toEqual(wanted);
});

describe('sending', () => {
  const seal = { policy: { request: 'seal', response: 'plain' }, body: '{"fsEnv":"x"}' };
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.clearAllMocks();
  });
  const net = (...statuses: number[]) => {
    const f = vi.fn();
    for (const status of statuses) f.mockResolvedValueOnce({ ok: status < 400, status });
    vi.stubGlobal('fetch', f);
    return f;
  };

  test('carries no cookie and no signature, and only the sealed body', async () => {
    prepareOutbound.mockResolvedValue(seal);
    const f = net(202);
    expect(await sendReturnCount('too-slow', 'en')).toBe(true);
    expect(prepareOutbound).toHaveBeenCalledWith(
      '/api/v1/return-question',
      'POST',
      '{"value":"too-slow","language":"en"}',
    );
    const [path, init] = f.mock.calls[0]!;
    expect(path).toBe('/api/v1/return-question');
    expect(init.credentials).toBe('omit');
    expect(Object.keys(init.headers)).toEqual(['content-type']);
    expect(init.body).toBe(seal.body);
  });

  test('never sends what it could not seal', async () => {
    const f = net(202);
    prepareOutbound.mockResolvedValue(undefined);
    expect(await sendReturnCount('too-slow', 'en')).toBe(false);
    prepareOutbound.mockRejectedValue(new Error('no key'));
    expect(await sendReturnCount('too-slow', 'en')).toBe(false);
    expect(f).not.toHaveBeenCalled();
  });

  test('tries once more when the server key rolled over, and reports a refusal', async () => {
    prepareOutbound.mockResolvedValue({ ...seal, recipientKid: 'k1' });
    expect((net(503, 202), await sendReturnCount('other', 'en'))).toBe(true);
    expect(invalidateEpoch).toHaveBeenCalledWith('k1');
    const f = net(503, 503, 202);
    expect(await sendReturnCount('other', 'en')).toBe(false);
    expect(f).toHaveBeenCalledTimes(2);
    expect((net(429), await sendReturnCount('other', 'en'))).toBe(false);
  });
});
