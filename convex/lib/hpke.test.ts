/// <reference types="vite/client" />
/**
 * The sealing wrapper's REQUIRED posture for admin routes: with
 * FS_HPKE_ADMIN_REQUIRED=true a cookie-session (passkey CMS) caller must seal,
 * while an `fsv1_` bearer caller (IaC, cannot seal) keeps plaintext. The member
 * knob (FS_HPKE_REQUIRED) never touches admin routes. Exercised through the
 * edges prefix (GET reveal / POST seal-both / PATCH seal-request).
 *
 * Plus the MEMBER knob on the three routes that were wrapped in `sealed()` but
 * had no policy entry until 2026-09 (raw-config copy, code redeem, mirror
 * request): the gate now refuses their plaintext and opens their sealed form.
 */
import { convexTest } from 'convex-test';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import schema from '../schema';
import { internal } from '../_generated/api';
import { signValue } from './cookies';
import { sha256Hex } from './crypto';
import { bearerHeaderPresent } from './hpke';
import { readAdminSealing } from '../sessionPosture';
import {
  bytesToB64Url,
  isSealedWire,
  kidFromPublicKey,
  routePolicy,
} from '../../src/shared/crypto/envelope';
import { serializePublicKey, serverKeyPairFromSeed } from '../../src/shared/crypto/hpke';
import { clientOpenResponse, clientPrepareRequest } from '../../src/shared/crypto/channel';
import type { Id } from '../_generated/dataModel';

// convex-test resolves a function under lib/ (e.g. `internal.lib.hpkeCrypto…`)
// as `<root>lib/hpkeCrypto` where <root> comes from the `_generated` key (`../`).
// Vite rewrites this directory's own matches to `./x.ts`, which that lookup
// never finds, so re-root them under `../lib/`.
const modules = Object.fromEntries(
  Object.entries(import.meta.glob('../**/*.*s')).map(([k, v]) => [
    k.startsWith('./') ? `../lib/${k.slice(2)}` : k,
    v,
  ]),
);
const ADMIN_SIGN_KEY = 'test-admin-sign';
const SERVER_SEED = new Uint8Array(32).fill(7);

beforeEach(() => {
  vi.stubEnv('SESSION_SIGNING_KEY', 'test-sign');
  vi.stubEnv('ADMIN_SESSION_SIGNING_KEY', ADMIN_SIGN_KEY);
  vi.stubEnv('IP_HASH_SALT', 'test-salt');
  vi.stubEnv('ACCOUNT_ID_PEPPER', 'test-pepper');
  vi.stubEnv('FS_SERVER_HPKE_SK', bytesToB64Url(SERVER_SEED));
});
afterEach(() => {
  vi.unstubAllEnvs();
});

async function setup() {
  const t = convexTest(schema, modules);
  const adminUserId = await t.run((ctx) =>
    ctx.db.insert('adminUsers', {
      username: 'op',
      displayName: 'Op',
      isActive: true,
      updatedAt: Date.now(),
    }),
  );
  const sid = `asid-${Math.random().toString(36).slice(2)}`;
  await t.mutation(internal.sessions.create, { sid, kind: 'admin', adminUserId, ttlMs: 3_600_000 });
  const cookie = `fs_admin_session=${await signValue(sid, ADMIN_SIGN_KEY)}`;
  const plaintext = `fsv1_${Math.random().toString(36).slice(2)}${Math.random().toString(36).slice(2)}`;
  await t.run(async (ctx) => {
    await ctx.db.insert('apiTokens', {
      name: 'iac',
      tokenHash: await sha256Hex(plaintext),
      tokenPrefix: plaintext.slice(0, 12),
      createdByAdminId: adminUserId,
      scopes: ['admin:servers:read', 'admin:servers:write', 'admin:settings:write'],
      subjectType: 'service',
      updatedAt: Date.now(),
    });
  });
  const kp = await serverKeyPairFromSeed(SERVER_SEED);
  const kid = await kidFromPublicKey(await serializePublicKey(kp.publicKey));
  return { t, cookie, bearer: `Bearer ${plaintext}`, kp, kid };
}

const SUMMARY = '/api/v1/admin/edges/summary';
const PREVIEW = '/api/v1/admin/edges/render/preview';
const CONFIG = '/api/v1/admin/edges/config';

describe('hpke: FS_HPKE_ADMIN_REQUIRED', () => {
  test('bearerHeaderPresent: only a well-formed Authorization: Bearer header counts', () => {
    const mk = (h: Record<string, string>) => new Request('https://x/', { headers: h });
    expect(bearerHeaderPresent(mk({ authorization: 'Bearer fsv1_abc' }))).toBe(true);
    expect(bearerHeaderPresent(mk({ Authorization: 'bearer fsv1_abc' }))).toBe(true);
    expect(bearerHeaderPresent(mk({ authorization: 'Bearer' }))).toBe(false);
    expect(bearerHeaderPresent(mk({ authorization: 'Basic abc' }))).toBe(false);
    expect(bearerHeaderPresent(mk({ cookie: 'fs_admin_session=x' }))).toBe(false);
    expect(bearerHeaderPresent(mk({}))).toBe(false);
  });

  test('knob off (default): cookie plaintext passes through on every verb class', async () => {
    const { t, cookie } = await setup();
    expect((await t.fetch(SUMMARY, { headers: { cookie } })).status).toBe(200);
    const preview = await t.fetch(PREVIEW, {
      method: 'POST',
      headers: { cookie, 'content-type': 'application/json' },
      body: JSON.stringify({ relayId: 'nope', family: 'other' }),
    });
    // Reached the handler (a validation-class failure, NOT the sealing gate).
    expect(preview.status).not.toBe(401);
    expect((await preview.json()).error?.code).not.toBe('hpke.sealed_required');
    const patch = await t.fetch(CONFIG, {
      method: 'PATCH',
      headers: { cookie, 'content-type': 'application/json' },
      body: JSON.stringify({ render: { enabled: false } }),
    });
    expect(patch.status).toBe(200);
  });

  test('FS_HPKE_REQUIRED alone (member knob) never gates admin routes', async () => {
    vi.stubEnv('FS_HPKE_REQUIRED', 'true');
    const { t, cookie } = await setup();
    expect((await t.fetch(SUMMARY, { headers: { cookie } })).status).toBe(200);
    const patch = await t.fetch(CONFIG, {
      method: 'PATCH',
      headers: { cookie, 'content-type': 'application/json' },
      body: JSON.stringify({ render: { enabled: false } }),
    });
    expect(patch.status).toBe(200);
  });

  test('legacy FS_E2EE_ADMIN_REQUIRED spelling still gates cookie callers (pre-rename deployment env)', async () => {
    vi.stubEnv('FS_E2EE_ADMIN_REQUIRED', 'true');
    const { t, cookie } = await setup();
    const get = await t.fetch(SUMMARY, { headers: { cookie } });
    expect(get.status).toBe(400);
    expect(await get.json()).toMatchObject({ error: { code: 'hpke.sealed_required' } });
  });

  test('knob on: a cookie caller is refused in plaintext (GET reveal, POST seal-both, PATCH seal-request) with hpke.sealed_required', async () => {
    vi.stubEnv('FS_HPKE_ADMIN_REQUIRED', 'true');
    const { t, cookie } = await setup();
    const get = await t.fetch(SUMMARY, { headers: { cookie } });
    expect(get.status).toBe(400);
    expect(await get.json()).toMatchObject({ error: { code: 'hpke.sealed_required' } });
    const post = await t.fetch(PREVIEW, {
      method: 'POST',
      headers: { cookie, 'content-type': 'application/json' },
      body: JSON.stringify({ relayId: 'nope', family: 'other' }),
    });
    expect(post.status).toBe(400);
    expect(await post.json()).toMatchObject({ error: { code: 'hpke.sealed_required' } });
    const patch = await t.fetch(CONFIG, {
      method: 'PATCH',
      headers: { cookie, 'content-type': 'application/json' },
      body: JSON.stringify({ render: { enabled: true } }),
    });
    expect(patch.status).toBe(400);
    expect(await patch.json()).toMatchObject({ error: { code: 'hpke.sealed_required' } });
    // Nothing was written by the refused PATCH.
    const rows = await t.run((ctx) => ctx.db.query('appSettings').collect());
    expect(rows.find((r) => r.key === 'edge.render.enabled')).toBeUndefined();
    // Anonymous plaintext is refused the same way (no bearer → sealing is required first).
    expect((await t.fetch(SUMMARY)).status).toBe(400);
    // A cookie session that ADDS a bogus bearer header is still a cookie caller:
    // the handler would authenticate the cookie and never check the bearer, so
    // the header must not buy a plaintext downgrade.
    const downgrade = await t.fetch(SUMMARY, {
      headers: { cookie, authorization: 'Bearer fsv1_bogus' },
    });
    expect(downgrade.status).toBe(400);
    expect(await downgrade.json()).toMatchObject({ error: { code: 'hpke.sealed_required' } });
    // ...nor by adding a REAL token: the cookie still authenticates, so the
    // handler would run with the cookie's privileges — the class is the
    // credential that authenticates, not any bearer that happens to be valid.
    const { bearer } = await setup();
    const realToken = await t.fetch(SUMMARY, { headers: { cookie, authorization: bearer } });
    expect(realToken.status).toBe(400);
    expect(await realToken.json()).toMatchObject({ error: { code: 'hpke.sealed_required' } });
  });

  test('knob on: an fsv1_ bearer caller keeps plaintext on every verb class', async () => {
    vi.stubEnv('FS_HPKE_ADMIN_REQUIRED', 'true');
    const { t, bearer } = await setup();
    expect((await t.fetch(SUMMARY, { headers: { authorization: bearer } })).status).toBe(200);
    // A stale / malformed / expired browser cookie riding along must not refuse
    // a VALID token: resolveAdmin falls through to the bearer when the cookie
    // fails, so the class follows the credential that authenticates.
    for (const stale of ['fs_admin_session=garbage', 'fs_admin_session=', 'fs_admin_session=a.b']) {
      const r = await t.fetch(SUMMARY, { headers: { authorization: bearer, cookie: stale } });
      expect(r.status).toBe(200);
    }
    const patch = await t.fetch(CONFIG, {
      method: 'PATCH',
      headers: { authorization: bearer, 'content-type': 'application/json' },
      body: JSON.stringify({ render: { enabled: true } }),
    });
    expect(patch.status).toBe(200);
    expect(await patch.json()).toEqual({ changedKeys: ['render.enabled'], warnings: [] });
    // A bogus bearer is still a "token caller" for the gate, but then fails auth (401, not 400).
    const bogus = await t.fetch(SUMMARY, { headers: { authorization: 'Bearer fsv1_nope' } });
    expect(bogus.status).toBe(401);
  });

  test('knob on: a SEALED cookie request is opened and the response sealed to the request ephemeral', async () => {
    vi.stubEnv('FS_HPKE_ADMIN_REQUIRED', 'true');
    const { t, cookie, kp, kid } = await setup();
    // GET reveal with a response ephemeral header.
    const prepGet = await clientPrepareRequest({
      serverPub: kp.publicKey,
      serverKid: kid,
      method: 'GET',
      path: SUMMARY,
      policy: routePolicy(SUMMARY, 'GET')!,
      bodyObj: undefined,
    });
    const get = await t.fetch(SUMMARY, {
      headers: { cookie, 'x-fs-resp-eph': prepGet.respEphPubB64! },
    });
    expect(get.status).toBe(200);
    expect(get.headers.get('x-fs-sealed')).toBe('1');
    const wire = await get.json();
    expect(isSealedWire(wire)).toBe(true);
    const opened = (await clientOpenResponse({
      serverKid: kid,
      method: 'GET',
      path: SUMMARY,
      respEphPriv: prepGet.respEphPriv!,
      wire,
    })) as { counts: { relays: number } };
    expect(opened.counts.relays).toBe(0);
    // PATCH seal-request.
    const prepPatch = await clientPrepareRequest({
      serverPub: kp.publicKey,
      serverKid: kid,
      method: 'PATCH',
      path: CONFIG,
      policy: routePolicy(CONFIG, 'PATCH')!,
      bodyObj: { render: { enabled: true } },
    });
    expect(isSealedWire(prepPatch.body)).toBe(true);
    const patch = await t.fetch(CONFIG, {
      method: 'PATCH',
      headers: { cookie, 'content-type': 'application/json' },
      body: JSON.stringify(prepPatch.body),
    });
    expect(patch.status).toBe(200);
    expect(await patch.json()).toEqual({ changedKeys: ['render.enabled'], warnings: [] });
  });
});

// --- FS_HPKE_ADMIN_REQUIRED readiness stamps (convex/sessionPosture.ts) -------

describe('hpke: admin sealing readiness stamps', () => {
  // The wrapper throttles stamps per isolate (module state shared across tests),
  // so every test starts its clock a day past the previous one.
  let clock = Date.UTC(2030, 0, 1);
  beforeEach(() => {
    clock += 86_400_000;
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(clock);
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  async function stamps(t: Awaited<ReturnType<typeof setup>>['t']) {
    return t.run((ctx) => readAdminSealing(ctx.db, Date.now()));
  }

  test('knob off: an unsealed CMS call is stamped unsealed (the flag would refuse it)', async () => {
    const { t, cookie } = await setup();
    expect((await t.fetch(SUMMARY, { headers: { cookie } })).status).toBe(200);
    const s = await stamps(t);
    expect(s.lastUnsealedAt).toBeGreaterThanOrEqual(clock);
    expect(s.lastSealedAt).toBeNull();
    expect(s.readyToEnable).toBe(false);
  });

  test('knob off: a sealed CMS call is stamped sealed, and readiness follows', async () => {
    const { t, cookie, kp, kid } = await setup();
    const prep = await clientPrepareRequest({
      serverPub: kp.publicKey,
      serverKid: kid,
      method: 'GET',
      path: SUMMARY,
      policy: routePolicy(SUMMARY, 'GET')!,
      bodyObj: undefined,
    });
    const get = await t.fetch(SUMMARY, {
      headers: { cookie, 'x-fs-resp-eph': prep.respEphPubB64! },
    });
    expect(get.status).toBe(200);
    const s = await stamps(t);
    expect(s.lastSealedAt).toBeGreaterThanOrEqual(clock);
    expect(s.lastUnsealedAt).toBeNull();
    expect(s.readyToEnable).toBe(true);
  });

  test('token callers, failed calls and anonymous probes are never stamped', async () => {
    const { t, bearer } = await setup();
    expect((await t.fetch(SUMMARY, { headers: { authorization: bearer } })).status).toBe(200);
    expect((await t.fetch(SUMMARY)).status).toBe(401);
    expect((await t.fetch(SUMMARY, { headers: { cookie: 'fs_admin_session=junk' } })).status).toBe(
      401,
    );
    const s = await stamps(t);
    expect(s).toEqual({ lastSealedAt: null, lastUnsealedAt: null, readyToEnable: false });
  });

  test('knob on: a refused call is not stamped (its caller is unknown before auth)', async () => {
    vi.stubEnv('FS_HPKE_ADMIN_REQUIRED', 'true');
    const { t, cookie } = await setup();
    expect((await t.fetch(SUMMARY, { headers: { cookie } })).status).toBe(400);
    expect((await stamps(t)).lastUnsealedAt).toBeNull();
  });
});

// --- member knob ---------------------------------------------------------------

const CONTENT = '/api/v1/subscription/content';
const REDEEM = '/api/v1/account/redeem-code';
const MIRROR = '/api/v1/mirror/request';

/** A signed-in member (free tier, no subscription row) + their cookie. */
async function memberSetup() {
  const { t, kp, kid } = await setup();
  const userId = await t.run(async (ctx) => {
    const tierId = await ctx.db.insert('tiers', {
      slug: 'free',
      name: 'Free',
      backend: 'remnawave',
      monthlyTrafficGb: 50,
      deviceLimit: 1,
      hwidLimit: 1,
      hwidEnabled: true,
      trafficStrategy: 'MONTH',
      isDefaultFree: true,
      isActive: true,
      priority: 0,
      expirationDaysAfterMembershipLapse: 0,
      updatedAt: Date.now(),
    });
    return ctx.db.insert('users', { tierId, status: 'active', updatedAt: Date.now() });
  });
  const sid = `sid-${Math.random().toString(36).slice(2)}`;
  await t.mutation(internal.sessions.create, {
    sid,
    kind: 'member',
    userId: userId as Id<'users'>,
    ttlMs: 3_600_000,
  });
  const cookie = `fs_session=${await signValue(sid, 'test-sign')}`;
  return { t, kp, kid, cookie };
}

const JSON_HDR = { 'content-type': 'application/json' };

describe('hpke: FS_HPKE_REQUIRED on the member routes sealed in 2026-09', () => {
  test('knob off (dual-mode): plaintext reaches the handlers', async () => {
    const { t, cookie } = await memberSetup();
    // No subscription row -> the handler's own 404, i.e. the gate let it through.
    const content = await t.fetch(CONTENT, { headers: { cookie } });
    expect(content.status).toBe(404);
    expect(await content.json()).toMatchObject({ error: { code: 'not_found' } });
    // The handler read the plaintext code (a bogus one -> the generic envelope).
    const redeem = await t.fetch(REDEEM, {
      method: 'POST',
      headers: { cookie, ...JSON_HDR },
      body: JSON.stringify({ code: 'not-a-real-code' }),
    });
    expect(redeem.status).toBe(400);
    expect(await redeem.json()).toMatchObject({ error: { code: 'code.invalid' } });
    const mirror = await t.fetch(MIRROR, { method: 'POST', headers: JSON_HDR, body: '{}' });
    expect(mirror.status).toBe(401);
  });

  test('knob on: plaintext is refused with hpke.sealed_required BEFORE auth, even for a signed-in member', async () => {
    vi.stubEnv('FS_HPKE_REQUIRED', 'true');
    const { t, cookie } = await memberSetup();
    for (const [path, init] of [
      [CONTENT, { headers: { cookie } }],
      [CONTENT, {}],
      [
        REDEEM,
        { method: 'POST', headers: { cookie, ...JSON_HDR }, body: JSON.stringify({ code: 'x' }) },
      ],
      [REDEEM, { method: 'POST', headers: JSON_HDR, body: JSON.stringify({ code: 'x' }) }],
      [MIRROR, { method: 'POST', headers: { cookie, ...JSON_HDR }, body: '{}' }],
      [MIRROR, { method: 'POST', headers: JSON_HDR, body: '{}' }],
    ] as [string, RequestInit][]) {
      const res = await t.fetch(path, init);
      expect(res.status, `${init.method ?? 'GET'} ${path}`).toBe(400);
      expect(await res.json()).toMatchObject({ error: { code: 'hpke.sealed_required' } });
    }
  });

  test('knob on: the sealed forms pass the gate and the handlers see the opened plaintext', async () => {
    vi.stubEnv('FS_HPKE_REQUIRED', 'true');
    const { t, kp, kid, cookie } = await memberSetup();

    // GET reveal: the ephemeral rides the x-fs-resp-eph header (as the SPA sends it).
    const prepGet = await clientPrepareRequest({
      serverPub: kp.publicKey,
      serverKid: kid,
      method: 'GET',
      path: CONTENT,
      policy: routePolicy(CONTENT, 'GET')!,
    });
    const anon = await t.fetch(CONTENT, { headers: { 'x-fs-resp-eph': prepGet.respEphPubB64! } });
    expect(anon.status).toBe(401); // past the gate, into auth
    const content = await t.fetch(CONTENT, {
      headers: { cookie, 'x-fs-resp-eph': prepGet.respEphPubB64! },
    });
    expect(content.status).toBe(404); // the handler ran (no subscription row); errors stay plaintext
    expect(content.headers.get('x-fs-sealed')).toBeNull();

    // SEAL_REQ: the code travels only inside the envelope; the handler gets the
    // opened body (a present-but-bogus code -> code.invalid, NOT the
    // 'code is required' validation error an unopened envelope would produce).
    const prepRedeem = await clientPrepareRequest({
      serverPub: kp.publicKey,
      serverKid: kid,
      method: 'POST',
      path: REDEEM,
      policy: routePolicy(REDEEM, 'POST')!,
      bodyObj: { code: 'not-a-real-code' },
    });
    expect(isSealedWire(prepRedeem.body)).toBe(true);
    const redeem = await t.fetch(REDEEM, {
      method: 'POST',
      headers: { cookie, ...JSON_HDR },
      body: JSON.stringify(prepRedeem.body),
    });
    expect(redeem.status).toBe(400);
    expect(await redeem.json()).toMatchObject({ error: { code: 'code.invalid' } });

    // POST seal-both (since the country question): the body travels sealed and
    // carries the response ephemeral inside it.
    const prepMirror = await clientPrepareRequest({
      serverPub: kp.publicKey,
      serverKid: kid,
      method: 'POST',
      path: MIRROR,
      policy: routePolicy(MIRROR, 'POST')!,
      bodyObj: { countryCode: null },
    });
    const mirror = await t.fetch(MIRROR, {
      method: 'POST',
      headers: JSON_HDR,
      body: JSON.stringify(prepMirror.body),
    });
    expect(mirror.status).toBe(401); // past the gate, into auth
  });
});

// --- REQUIRED routes: where a member connects from -------------------------------

const REGION = '/api/v1/account/connection-region';
const MEMBER_COUNTRY = '/api/v1/admin/member-country/';

describe('hpke: routes that refuse plaintext whatever the knobs say (required)', () => {
  async function both() {
    const { t, cookie: adminCookie, bearer, kp, kid } = await setup();
    const userId = await t.run(async (ctx) => {
      const tierId = await ctx.db.insert('tiers', {
        slug: 'free',
        name: 'Free',
        backend: 'remnawave',
        monthlyTrafficGb: 50,
        deviceLimit: 1,
        hwidLimit: 1,
        hwidEnabled: true,
        trafficStrategy: 'MONTH',
        isDefaultFree: true,
        isActive: true,
        priority: 0,
        expirationDaysAfterMembershipLapse: 0,
        updatedAt: Date.now(),
      });
      return ctx.db.insert('users', { tierId, status: 'active', updatedAt: Date.now() });
    });
    const sid = `sid-${Math.random().toString(36).slice(2)}`;
    await t.mutation(internal.sessions.create, { sid, kind: 'member', userId, ttlMs: 3_600_000 });
    const cookie = `fs_session=${await signValue(sid, 'test-sign')}`;
    return { t, cookie, adminCookie, bearer, kp, kid, userId };
  }

  test('both knobs off: plaintext is still refused, for a member, an admin cookie and a token', async () => {
    const { t, cookie, adminCookie, bearer, userId } = await both();
    for (const [path, init] of [
      [REGION, { headers: { cookie } }],
      [
        REGION,
        {
          method: 'POST',
          headers: { cookie, ...JSON_HDR },
          body: JSON.stringify({ region: 'IR' }),
        },
      ],
      [`${MEMBER_COUNTRY}${userId}`, { headers: { cookie: adminCookie } }],
      [`${MEMBER_COUNTRY}${userId}`, { headers: { authorization: bearer } }],
    ] as [string, RequestInit][]) {
      const res = await t.fetch(path, init);
      expect(res.status, `${init.method ?? 'GET'} ${path}`).toBe(400);
      expect(await res.json()).toMatchObject({ error: { code: 'hpke.sealed_required' } });
    }
  });

  test('the sealed forms work: the request body is an envelope, the response ciphertext', async () => {
    const { t, cookie, adminCookie, kp, kid, userId } = await both();
    const open = async (path: string, method: string, respEphPriv: CryptoKey, res: Response) => {
      expect(res.status).toBe(200);
      expect(res.headers.get('x-fs-sealed')).toBe('1');
      const wire = await res.json();
      expect(isSealedWire(wire)).toBe(true);
      return clientOpenResponse({ serverKid: kid, method, path, respEphPriv, wire });
    };
    // GET reveal.
    const prepGet = await clientPrepareRequest({
      serverPub: kp.publicKey,
      serverKid: kid,
      method: 'GET',
      path: REGION,
      policy: routePolicy(REGION, 'GET')!,
    });
    const view = await open(
      REGION,
      'GET',
      prepGet.respEphPriv!,
      await t.fetch(REGION, { headers: { cookie, 'x-fs-resp-eph': prepGet.respEphPubB64! } }),
    );
    // No key yet: the control does not apply.
    expect(view).toMatchObject({ applies: false, choice: null, options: [] });
    // POST seal-both: the choice travels only inside the envelope.
    const prepPost = await clientPrepareRequest({
      serverPub: kp.publicKey,
      serverKid: kid,
      method: 'POST',
      path: REGION,
      policy: routePolicy(REGION, 'POST')!,
      bodyObj: { region: null },
    });
    expect(isSealedWire(prepPost.body)).toBe(true);
    expect(JSON.stringify(prepPost.body)).not.toContain('region');
    await open(
      REGION,
      'POST',
      prepPost.respEphPriv!,
      await t.fetch(REGION, {
        method: 'POST',
        headers: { cookie, ...JSON_HDR },
        body: JSON.stringify(prepPost.body),
      }),
    );
    // The admin member view.
    const path = `${MEMBER_COUNTRY}${userId}`;
    const prepAdmin = await clientPrepareRequest({
      serverPub: kp.publicKey,
      serverKid: kid,
      method: 'GET',
      path,
      policy: routePolicy(path, 'GET')!,
    });
    const admin = await open(
      path,
      'GET',
      prepAdmin.respEphPriv!,
      await t.fetch(path, {
        headers: { cookie: adminCookie, 'x-fs-resp-eph': prepAdmin.respEphPubB64! },
      }),
    );
    expect(admin).toMatchObject({ keys: [] });
  });

  test('the admin member view is for a signed-in admin only: a token is refused even when it seals', async () => {
    const { t, kp, kid, userId } = await both();
    const plaintext = `fsv1_${Math.random().toString(36).slice(2)}${Math.random().toString(36).slice(2)}`;
    await t.run(async (ctx) => {
      const createdByAdminId = (await ctx.db.query('adminUsers').first())!._id;
      await ctx.db.insert('apiTokens', {
        name: 'reader',
        tokenHash: await sha256Hex(plaintext),
        tokenPrefix: plaintext.slice(0, 12),
        createdByAdminId,
        scopes: ['admin:users:read'],
        subjectType: 'service',
        updatedAt: Date.now(),
      });
    });
    const path = `${MEMBER_COUNTRY}${userId}`;
    const prep = await clientPrepareRequest({
      serverPub: kp.publicKey,
      serverKid: kid,
      method: 'GET',
      path,
      policy: routePolicy(path, 'GET')!,
    });
    const res = await t.fetch(path, {
      headers: { authorization: `Bearer ${plaintext}`, 'x-fs-resp-eph': prep.respEphPubB64! },
    });
    expect(res.status).toBe(401);
    expect(res.headers.get('x-fs-sealed')).toBeNull();
  });
});
