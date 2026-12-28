/// <reference types="vite/client" />
/**
 * The returning-member question (docs/privacy.md §7c): only weekly totals are
 * kept, the route is anonymous and sealed, off by default, and old weeks go.
 */
import { convexTest } from 'convex-test';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import schema from './schema';
import { api, internal } from './_generated/api';
import { weekOf } from './returnQuestion';
import { bytesToB64Url, kidFromPublicKey, routePolicy } from '../src/shared/crypto/envelope';
import { serializePublicKey, serverKeyPairFromSeed } from '../src/shared/crypto/hpke';
import { clientPrepareRequest } from '../src/shared/crypto/channel';
import { RETURN_QUESTION_PATH } from '../src/shared/contracts/returnQuestion';

const modules = import.meta.glob('./**/*.*s');
const SERVER_SEED = new Uint8Array(32).fill(9);
const DAY = 86_400_000;

beforeEach(() => {
  vi.stubEnv('IP_HASH_SALT', 'test-salt');
  vi.stubEnv('SESSION_SIGNING_KEY', 'test-sign');
  vi.stubEnv('FS_SERVER_HPKE_SK', bytesToB64Url(SERVER_SEED));
});
afterEach(() => {
  vi.unstubAllEnvs();
  vi.useRealTimers();
});

type T = ReturnType<typeof convexTest>;
const CONFIG = {
  enabled: true,
  cloudflareEnabled: false,
  collectCountry: true,
  collectCity: true,
  collectAsn: true,
  asnHeader: 'x-client-asn',
  retentionDays: 90,
};
const turn = (t: T, returnQuestion?: boolean) =>
  t.mutation(internal.issueReports.setConfig, {
    ...CONFIG,
    ...(returnQuestion === undefined ? {} : { returnQuestion }),
  });
const rows = (t: T) => t.run((ctx) => ctx.db.query('returnAnswers').collect());

async function send(t: T, body: Record<string, unknown>, headers: Record<string, string> = {}) {
  const kp = await serverKeyPairFromSeed(SERVER_SEED);
  const prep = await clientPrepareRequest({
    serverPub: kp.publicKey,
    serverKid: await kidFromPublicKey(await serializePublicKey(kp.publicKey)),
    method: 'POST',
    path: RETURN_QUESTION_PATH,
    policy: routePolicy(RETURN_QUESTION_PATH, 'POST')!,
    bodyObj: body,
  });
  const wire = JSON.stringify(prep.body);
  return t.fetch(RETURN_QUESTION_PATH, {
    method: 'POST',
    // As a browser sends it: a body cap reads this header, and a sealed body is
    // far larger than the answer in it.
    headers: {
      'content-type': 'application/json',
      'content-length': String(wire.length),
      ...headers,
    },
    body: wire,
  });
}

describe('weekOf', () => {
  test('is the Monday, UTC', () => {
    expect(weekOf(Date.UTC(2026, 11, 27, 23, 59))).toBe('2026-12-21'); // Sunday
    expect(weekOf(Date.UTC(2026, 11, 28))).toBe('2026-12-28'); // Monday 00:00
    expect(weekOf(Date.UTC(2027, 0, 1))).toBe('2026-12-28'); // across the year
    expect(weekOf(0)).toBe('1969-12-29');
  });
});

describe('POST /api/v1/return-question', () => {
  test('off by default: accepted, nothing kept, and the public bit says off', async () => {
    const t = convexTest(schema, modules);
    expect((await send(t, { value: 'too-slow', language: 'en' })).status).toBe(202);
    expect(await rows(t)).toEqual([]);
    expect((await t.query(api.publicConfig.get, {})).returnQuestion).toBe(false);
    await turn(t, true);
    expect((await t.query(api.publicConfig.get, {})).returnQuestion).toBe(true);
  });

  test('one row per week and language, a count per answer, and nothing else', async () => {
    const t = convexTest(schema, modules);
    await turn(t, true);
    const auditBefore = await t.run((ctx) => ctx.db.query('auditLog').collect());
    for (const value of ['shown', 'too-slow', 'too-slow'])
      expect(
        (
          await send(
            t,
            { value, language: 'en', userId: 'u1', country: 'IR', detail: 'free text' },
            { cookie: 'fs_session=whatever', 'x-forwarded-for': '203.0.113.7' },
          )
        ).status,
      ).toBe(202);
    const kept = await rows(t);
    // ONE row: a row per answer would carry the moment a rare answer was given.
    expect(kept).toHaveLength(1);
    const { _id, _creationTime, ...own } = kept[0]!;
    expect(own).toEqual({
      week: weekOf(Date.now()),
      language: 'en',
      counts: { shown: 1, 'too-slow': 2 },
    });
    expect(await t.run((ctx) => ctx.db.query('auditLog').collect())).toEqual(auditBefore);
  });

  test('an unsealed answer is refused', async () => {
    const t = convexTest(schema, modules);
    await turn(t, true);
    const res = await t.fetch(RETURN_QUESTION_PATH, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ value: 'too-slow', language: 'en' }),
    });
    expect(res.status).toBe(400);
    expect((await res.json()).error.code).toBe('hpke.sealed_required');
    expect(await rows(t)).toEqual([]);
  });

  test('only listed answers and languages count', async () => {
    const t = convexTest(schema, modules);
    await turn(t, true);
    for (const body of [
      { value: 'I left because', language: 'en' },
      { value: 'too-slow', language: 'xx' },
      { value: 'too-slow' },
      { language: 'en' },
      { value: ['too-slow'], language: 'en' },
    ])
      expect((await send(t, body)).status).toBe(400);
    expect(await rows(t)).toEqual([]);
  });

  test('one address cannot fill the totals', async () => {
    const t = convexTest(schema, modules);
    await turn(t, true);
    const statuses: number[] = [];
    for (let i = 0; i < 62; i++)
      statuses.push((await send(t, { value: 'other', language: 'en' })).status);
    expect(statuses.filter((s) => s === 202)).toHaveLength(60);
    expect(statuses.at(-1)).toBe(429);
    expect((await rows(t))[0]!.counts).toEqual({ other: 60 });
  });
});

describe('the switch', () => {
  test('a save from an admin page that does not know it leaves it as it is', async () => {
    const t = convexTest(schema, modules);
    await turn(t, true);
    expect((await turn(t)).returnQuestion).toBe(true);
    expect((await turn(t, false)).returnQuestion).toBe(false);
    const audit = await t.run((ctx) => ctx.db.query('auditLog').collect());
    expect(audit.at(-1)!.payload).toMatchObject({ returnQuestion: false });
  });
});

describe('summary and clean-up', () => {
  test('sums the weeks, whole and by language', async () => {
    const t = convexTest(schema, modules);
    await t.run(async (ctx) => {
      for (const [week, language, counts] of [
        ['2026-12-14', 'en', { 'too-slow': 3, shown: 9 }],
        ['2026-12-21', 'en', { 'too-slow': 4 }],
        ['2026-12-21', 'fa', { 'no-need': 2 }],
      ] as [string, string, Record<string, number>][])
        await ctx.db.insert('returnAnswers', { week, language, counts });
    });
    expect(await t.query(internal.returnQuestion.summary, {})).toEqual({
      since: '2026-12-14',
      totals: { 'too-slow': 7, shown: 9, 'no-need': 2 },
      byLanguage: [
        { language: 'en', totals: { 'too-slow': 7, shown: 9 } },
        { language: 'fa', totals: { 'no-need': 2 } },
      ],
    });
  });

  test('the daily issue-telemetry sweep drops weeks past 12 months and keeps the rest', async () => {
    const t = convexTest(schema, modules);
    const now = Date.now();
    await t.run(async (ctx) => {
      for (const days of [0, 300, 365, 373, 800])
        await ctx.db.insert('returnAnswers', {
          week: weekOf(now - days * DAY),
          language: 'en',
          counts: { other: 1 },
        });
    });
    await t.mutation(internal.issueReports.sweep, {});
    expect((await rows(t)).map((r) => r.week).sort()).toEqual(
      [365, 300, 0].map((d) => weekOf(now - d * DAY)),
    );
  });
});
