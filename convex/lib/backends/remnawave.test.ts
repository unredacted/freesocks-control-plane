import { afterEach, describe, expect, test, vi } from 'vitest';
import { normalizeSubscriptionUserAgent } from './remnawaveUserAgent';
import {
  remnawaveBulkUpdateTrafficLimit,
  remnawaveDeleteDevice,
  remnawaveDeleteUser,
  remnawaveFetchSubscription,
  remnawaveGetUser,
  remnawaveHardenLogging,
  remnawaveHealth,
  remnawaveListNodeInbounds,
  remnawaveIssueUser,
  remnawaveMajorVersion,
  remnawaveResetTraffic,
  remnawaveResolveUserIdByShortUuid,
  remnawaveSetStatus,
  remnawaveTestConnection,
  remnawaveUpdateUser,
  type RemnawaveConfig,
  remnawaveListHosts,
  remnawaveUpdateHost,
  remnawaveGetNodeInventory,
} from './remnawave';

// A deliberately secret-looking token + an internal host: the error path must
// never surface either (see the leak test at the bottom).
const cfg: RemnawaveConfig = {
  baseUrl: 'https://panel.internal',
  apiToken: 'SECRET_TOKEN_DO_NOT_LEAK',
};
// A valid RFC-4122 UUID (Zod 4's .uuid() enforces the version/variant bits).
const UUID = '550e8400-e29b-41d4-a716-446655440000';

interface Captured {
  path: string;
  method: string;
  headers: Record<string, string>;
  body: Record<string, unknown> | undefined;
}
let calls: Captured[] = [];

/** Install a routing fetch stub; `handler` maps (path, method) to a Response. */
function mockFetch(handler: (path: string, method: string) => Response): void {
  calls = [];
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: string | URL, init: RequestInit = {}) => {
      const url = new URL(typeof input === 'string' ? input : input.toString());
      const method = (init.method ?? 'GET').toUpperCase();
      calls.push({
        path: url.pathname,
        method,
        headers: (init.headers ?? {}) as Record<string, string>,
        body: init.body ? (JSON.parse(init.body as string) as Record<string, unknown>) : undefined,
      });
      return handler(url.pathname, method);
    }),
  );
}

function jsonRes(obj: unknown, status = 200): Response {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

/** A schema-valid Remnawave user, overridable per test. */
function userObj(over: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    uuid: UUID,
    shortUuid: 'short123',
    username: 'fs_user',
    status: 'ACTIVE',
    trafficLimitBytes: 1000,
    trafficLimitStrategy: 'MONTH',
    usedTrafficBytes: 0,
    expireAt: null,
    hwidDeviceLimit: null,
    subscriptionUrl: 'https://panel.internal/sub/short123',
    ...over,
  };
}

afterEach(() => vi.unstubAllGlobals());

describe('remnawaveIssueUser', () => {
  test('POSTs /api/users with a bearer token and maps the response', async () => {
    mockFetch((path, method) => {
      if (path === '/api/users' && method === 'POST')
        return jsonRes(
          userObj({
            uuid: UUID,
            shortUuid: 'sc',
            subscriptionUrl: 'https://panel.internal/sub/sc',
          }),
        );
      throw new Error(`unexpected ${method} ${path}`);
    });
    const issued = await remnawaveIssueUser(cfg, {
      username: 'fs_user',
      trafficLimitBytes: 1000,
      expireAt: null,
      tag: 'free',
    });
    expect(issued).toMatchObject({
      backendUserId: UUID,
      backendShortId: 'sc',
      subscriptionUrl: 'https://panel.internal/sub/sc',
    });
    expect(calls[0]!.method).toBe('POST');
    expect(calls[0]!.headers.authorization).toBe('Bearer SECRET_TOKEN_DO_NOT_LEAK');
    // tag is uppercased to Remnawave's [A-Z0-9_]; expireAt:null becomes a
    // far-future sentinel (Remnawave REQUIRES the field).
    expect(calls[0]!.body).toMatchObject({ username: 'fs_user', tag: 'FREE' });
    expect(typeof calls[0]!.body!.expireAt).toBe('string');
    // No strategy supplied → defaults to MONTH; no mode group → field omitted.
    expect(calls[0]!.body!.trafficLimitStrategy).toBe('MONTH');
    expect(calls[0]!.body!.activeInternalSquads).toBeUndefined();
  });

  test('pins an OFF-ORIGIN backend-reported subscriptionUrl to the backend fallback (Review D-#4)', async () => {
    // A compromised backend returning an attacker-chosen URL must not make FCP
    // fetch + publicly re-serve it: anything off the instance's own origin is
    // replaced by the conventional /api/sub/<shortUuid> on the backend origin.
    mockFetch((path, method) => {
      if (path === '/api/users' && method === 'POST')
        return jsonRes(
          userObj({
            uuid: UUID,
            shortUuid: 'sc',
            subscriptionUrl: 'http://169.254.169.254/latest/meta-data',
          }),
        );
      throw new Error(`unexpected ${method} ${path}`);
    });
    const issued = await remnawaveIssueUser(cfg, {
      username: 'fs_user',
      trafficLimitBytes: null,
      expireAt: null,
      tag: 'free',
    });
    expect(issued.subscriptionUrl).toBe('https://panel.internal/api/sub/sc');
  });

  test('tolerates a create response that omits usedTrafficBytes (new user)', async () => {
    mockFetch((path, method) => {
      if (path === '/api/users' && method === 'POST') {
        const u = userObj({
          uuid: UUID,
          shortUuid: 'sc',
          subscriptionUrl: 'https://panel.internal/sub/sc',
        });
        delete u.usedTrafficBytes; // Remnawave omits it for a brand-new user.
        return jsonRes(u);
      }
      throw new Error(`unexpected ${method} ${path}`);
    });
    const issued = await remnawaveIssueUser(cfg, {
      username: 'fs_user',
      trafficLimitBytes: null,
      expireAt: null,
      tag: 'free',
    });
    expect(issued.backendUserId).toBe(UUID);
  });

  test('maps the placement handle into activeInternalSquads', async () => {
    mockFetch(() => jsonRes(userObj()));
    await remnawaveIssueUser(cfg, {
      username: 'u',
      trafficLimitBytes: null,
      expireAt: null,
      tag: 'member',
      placement: 'squad-1',
    });
    expect(calls[0]!.body!.activeInternalSquads).toEqual(['squad-1']);
  });

  test('tolerates a { response: ... } envelope', async () => {
    mockFetch(() => jsonRes({ response: userObj({ shortUuid: 'wrapped' }) }));
    const issued = await remnawaveIssueUser(cfg, {
      username: 'u',
      trafficLimitBytes: null,
      expireAt: null,
      tag: 't',
    });
    expect(issued.backendShortId).toBe('wrapped');
  });

  test('throws a schema-mismatch error on a malformed response', async () => {
    mockFetch(() => jsonRes({ uuid: 'not-a-uuid' }));
    await expect(
      remnawaveIssueUser(cfg, { username: 'u', trafficLimitBytes: null, expireAt: null, tag: 't' }),
    ).rejects.toThrow(/schema mismatch/i);
  });

  test('a schema-mismatch create attempts orphan cleanup by username, then throws', async () => {
    // The backend CREATED the user but the response can't be parsed (version
    // drift): we lost the uuid, so the only handle is the unique username.
    mockFetch((path, method) => {
      if (path === '/api/users' && method === 'POST') return jsonRes({ uuid: 'not-a-uuid' });
      if (path === '/api/users/by-username/u' && method === 'GET') return jsonRes({ uuid: UUID });
      if (path === `/api/users/${UUID}` && method === 'DELETE') return jsonRes({});
      throw new Error(`unexpected ${method} ${path}`);
    });
    await expect(
      remnawaveIssueUser(cfg, { username: 'u', trafficLimitBytes: null, expireAt: null, tag: 't' }),
    ).rejects.toThrow(/schema mismatch/i);
    expect(calls.map((c) => `${c.method} ${c.path}`)).toEqual([
      'POST /api/users',
      'GET /api/users/by-username/u',
      `DELETE /api/users/${UUID}`,
    ]);
  });

  test('a definitive 4xx create rejection does NOT attempt cleanup', async () => {
    mockFetch((path, method) => {
      if (path === '/api/users' && method === 'POST') return jsonRes({ message: 'bad' }, 422);
      throw new Error(`unexpected ${method} ${path}`);
    });
    await expect(
      remnawaveIssueUser(cfg, { username: 'u', trafficLimitBytes: null, expireAt: null, tag: 't' }),
    ).rejects.toThrow(/422/);
    expect(calls).toHaveLength(1);
  });

  test('a cleanup lookup that finds nothing still surfaces the original error', async () => {
    mockFetch((path, method) => {
      if (path === '/api/users' && method === 'POST') return jsonRes({ uuid: 'not-a-uuid' });
      if (path.startsWith('/api/users/by-username/')) return jsonRes({ message: 'nf' }, 404);
      throw new Error(`unexpected ${method} ${path}`);
    });
    await expect(
      remnawaveIssueUser(cfg, { username: 'u', trafficLimitBytes: null, expireAt: null, tag: 't' }),
    ).rejects.toThrow(/schema mismatch/i);
  });
});

describe('remnawaveGetUser', () => {
  function routeUserAndDevices(user: Record<string, unknown>, devicesStatus = 200): void {
    mockFetch((path, method) => {
      // Real Remnawave: GET /api/hwid/devices/{userUuid}, wrapped in {response}.
      if (path.startsWith('/api/hwid/devices'))
        return devicesStatus === 200
          ? jsonRes({
              response: {
                total: 1,
                devices: [
                  {
                    hwid: 'd1',
                    platform: 'ios',
                    deviceModel: 'iPhone',
                    createdAt: '2026-01-01T00:00:00.000Z',
                    updatedAt: '2026-01-02T00:00:00.000Z',
                  },
                ],
              },
            })
          : jsonRes({ error: 'nope' }, devicesStatus);
      if (path.startsWith('/api/users/') && method === 'GET') return jsonRes(user);
      throw new Error(`unexpected ${method} ${path}`);
    });
  }

  test.each([
    ['ACTIVE', 'active'],
    ['DISABLED', 'disabled'],
    ['LIMITED', 'limited'],
    ['EXPIRED', 'expired'],
  ])('maps backend status %s -> %s', async (backendStatus, expected) => {
    routeUserAndDevices(userObj({ status: backendStatus }));
    const state = await remnawaveGetUser(cfg, UUID);
    expect(state.status).toBe(expected);
  });

  test('merges device list and maps traffic fields', async () => {
    routeUserAndDevices(userObj({ trafficLimitBytes: 500, usedTrafficBytes: 250 }));
    const state = await remnawaveGetUser(cfg, UUID);
    expect(state.trafficLimitBytes).toBe(500);
    expect(state.usedTrafficBytes).toBe(250);
    // createdAt -> firstSeenAt, updatedAt -> lastSeenAt; platform/model pass through.
    expect(state.devices).toEqual([
      {
        hwid: 'd1',
        platform: 'ios',
        deviceModel: 'iPhone',
        firstSeenAt: '2026-01-01T00:00:00.000Z',
        lastSeenAt: '2026-01-02T00:00:00.000Z',
      },
    ]);
  });

  test('surfaces the backend onlineAt stamp (and tolerates its absence)', async () => {
    routeUserAndDevices(userObj({ onlineAt: '2026-07-20T12:34:56.000Z' }));
    const withStamp = await remnawaveGetUser(cfg, UUID);
    expect(withStamp.onlineAt).toBe('2026-07-20T12:34:56.000Z');

    routeUserAndDevices(userObj()); // older backends omit the field entirely
    const withoutStamp = await remnawaveGetUser(cfg, UUID);
    expect(withoutStamp.onlineAt).toBeUndefined();
  });

  test('degrades to no devices when the hwid endpoint fails', async () => {
    routeUserAndDevices(userObj(), 404);
    const state = await remnawaveGetUser(cfg, UUID);
    expect(state.devices).toEqual([]);
    expect(state.status).toBe('active');
  });

  // Regression: Remnawave 2.x moved used traffic into a nested `userTraffic`
  // object on GET (no top-level `usedTrafficBytes`). The old top-level read was
  // silently coerced to 0 by `.nullish()`, freezing the account counter at "0 B".
  test('reads used traffic from the nested userTraffic (2.x GET shape)', async () => {
    const u = userObj({ trafficLimitBytes: 500 });
    delete u.usedTrafficBytes; // 2.x GET carries no top-level field
    u.userTraffic = { usedTrafficBytes: 4096, lifetimeUsedTrafficBytes: 9000, onlineAt: null };
    routeUserAndDevices(u);
    const state = await remnawaveGetUser(cfg, UUID);
    expect(state.usedTrafficBytes).toBe(4096); // not 0
    expect(state.trafficLimitBytes).toBe(500);
  });

  test('prefers nested userTraffic over a stale flat usedTrafficBytes', async () => {
    routeUserAndDevices(
      userObj({ usedTrafficBytes: 250, userTraffic: { usedTrafficBytes: 4096 } }),
    );
    const state = await remnawaveGetUser(cfg, UUID);
    expect(state.usedTrafficBytes).toBe(4096);
  });

  // 0 is the backend's UNLIMITED sentinel (the update path sends null → 0); the
  // read path must map it back to null or the member hero renders "… / 0 B"
  // instead of the Unlimited badge.
  test.each([
    [0, null],
    [null, null],
    [500, 500],
  ])('maps trafficLimitBytes %s -> %s (0 = unlimited sentinel)', async (panelValue, expected) => {
    routeUserAndDevices(userObj({ trafficLimitBytes: panelValue }));
    const state = await remnawaveGetUser(cfg, UUID);
    expect(state.trafficLimitBytes).toBe(expected);
  });
});

describe('remnawaveUpdateUser (Bug 14: mode group clear vs set vs absent)', () => {
  test('omits activeInternalSquads when the mode group field is absent', async () => {
    mockFetch(() => jsonRes(userObj()));
    await remnawaveUpdateUser(cfg, UUID, { trafficLimitBytes: 10 });
    expect(calls[0]!.method).toBe('PATCH');
    // Remnawave update is PATCH /api/users with the uuid in the BODY (no path param).
    expect(calls[0]!.path).toBe('/api/users');
    expect(calls[0]!.body!.uuid).toBe(UUID);
    expect('activeInternalSquads' in calls[0]!.body!).toBe(false);
    expect(calls[0]!.body!.trafficLimitBytes).toBe(10);
  });

  test('clears every mode group when the placement set has no primary', async () => {
    mockFetch(() => jsonRes(userObj()));
    await remnawaveUpdateUser(cfg, UUID, { placementSet: { primary: null, extras: ['sq-2'] } });
    expect(calls[0]!.body!.activeInternalSquads).toEqual([]);
  });

  test('sets the mode group when placement is present and a value', async () => {
    mockFetch(() => jsonRes(userObj()));
    await remnawaveUpdateUser(cfg, UUID, { placementSet: { primary: 'sq-9', extras: [] } });
    expect(calls[0]!.body!.activeInternalSquads).toEqual(['sq-9']);
  });

  test('sends the whole membership, mode group first: the backup group is never dropped', async () => {
    mockFetch(() => jsonRes(userObj()));
    await remnawaveUpdateUser(cfg, UUID, {
      placementSet: { primary: 'sq-hy', extras: ['sq-reality', 'sq-hy'] },
    });
    expect(calls[0]!.body!.activeInternalSquads).toEqual(['sq-hy', 'sq-reality']);
  });

  test('a patch without a placement set leaves the groups alone', async () => {
    mockFetch(() => jsonRes(userObj()));
    await remnawaveUpdateUser(cfg, UUID, { trafficLimitBytes: 10 });
    expect(calls[0]!.body!.activeInternalSquads).toBeUndefined();
  });
});

describe('remnawaveSetStatus (dedicated enable/disable action)', () => {
  test('POSTs the enable/disable action endpoints (not a status PATCH)', async () => {
    mockFetch(() => jsonRes({}));
    await remnawaveSetStatus(cfg, UUID, true);
    expect(calls[0]!.method).toBe('POST');
    expect(calls[0]!.path).toBe(`/api/users/${UUID}/actions/enable`);
    await remnawaveSetStatus(cfg, UUID, false);
    expect(calls[1]!.path).toBe(`/api/users/${UUID}/actions/disable`);
  });

  // The backend's actions endpoints are NOT idempotent: enable on an ACTIVE user
  // 400s (A030), disable on a disabled user 400s (A029). FCP treats "already in
  // the requested state" as success — the tier push unconditionally re-enables
  // before every update, so without this every free→member upgrade of a live
  // (enabled) key failed before the traffic/expiry PATCH ever ran.
  test('swallows 400 A030 "User already enabled" on enable', async () => {
    mockFetch(() =>
      jsonRes(
        { timestamp: 'now', path: '/x', message: 'User already enabled', errorCode: 'A030' },
        400,
      ),
    );
    await expect(remnawaveSetStatus(cfg, UUID, true)).resolves.toBeUndefined();
  });

  test('swallows 400 A029 "User already disabled" on disable', async () => {
    mockFetch(() =>
      jsonRes(
        { timestamp: 'now', path: '/x', message: 'User already disabled', errorCode: 'A029' },
        400,
      ),
    );
    await expect(remnawaveSetStatus(cfg, UUID, false)).resolves.toBeUndefined();
  });

  test('a mismatched-direction "already" rejection still throws', async () => {
    // enable answered with "already disabled" is a real contract surprise, not
    // the benign no-op — it must surface.
    mockFetch(() => jsonRes({ message: 'User already disabled', errorCode: 'A029' }, 400));
    await expect(remnawaveSetStatus(cfg, UUID, true)).rejects.toThrow(/400/);
  });

  test('any other 400 still throws', async () => {
    mockFetch(() => jsonRes({ message: 'Validation failed', errorCode: 'A001' }, 400));
    await expect(remnawaveSetStatus(cfg, UUID, true)).rejects.toThrow(/400/);
  });
});

describe('remnawaveResetTraffic / remnawaveDeleteUser', () => {
  test('reset hits the reset-traffic action endpoint', async () => {
    mockFetch(() => jsonRes({}));
    await remnawaveResetTraffic(cfg, UUID);
    expect(calls[0]!.method).toBe('POST');
    expect(calls[0]!.path).toBe(`/api/users/${UUID}/actions/reset-traffic`);
  });

  test('delete issues DELETE on the user', async () => {
    mockFetch(() => jsonRes({}));
    await remnawaveDeleteUser(cfg, UUID);
    expect(calls[0]!.method).toBe('DELETE');
    expect(calls[0]!.path).toBe(`/api/users/${UUID}`);
  });
});

describe('normalizeSubscriptionUserAgent', () => {
  test('rewrites SFL and bare sing-box UAs to a recognized SFA UA, keeping the core version', () => {
    // The exact broken/working matrix from the 2026-08-30 live probe.
    expect(normalizeSubscriptionUserAgent('SFL/1.14.0-beta.17 sing-box 1.13.0')).toBe(
      'SFA/1.13.0 (sing-box 1.13.0)',
    );
    expect(normalizeSubscriptionUserAgent('sing-box 1.12.0')).toBe('SFA/1.12.0 (sing-box 1.12.0)');
    expect(normalizeSubscriptionUserAgent('sing-box/v1.13.0-beta.2')).toBe(
      'SFA/1.13.0 (sing-box 1.13.0)',
    );
    // No parseable core version → SFL's own version, then the modern-era default.
    expect(normalizeSubscriptionUserAgent('SFL/1.14.0')).toBe('SFA/1.14.0 (sing-box 1.14.0)');
    expect(normalizeSubscriptionUserAgent('SFW/1.14.0')).toBe('SFA/1.14.0 (sing-box 1.14.0)');
    expect(normalizeSubscriptionUserAgent('SFL (sing-box 1.14.0; language en_US)')).toBe(
      'SFA/1.14.0 (sing-box 1.14.0)',
    );
    expect(normalizeSubscriptionUserAgent('SFW (sing-box 1.14.0; language zh_CN)')).toBe(
      'SFA/1.14.0 (sing-box 1.14.0)',
    );
    expect(normalizeSubscriptionUserAgent('SingBox pro')).toBe('SFA/1.12.0 (sing-box 1.12.0)');
  });

  test('names FlClash on Windows and Linux, ClashX Meta and Everywhere the way the Mihomo rule takes them', () => {
    expect(normalizeSubscriptionUserAgent('clash/v0.9.4 clash-verge Platform/windows')).toBe(
      'FlClash/v0.9.4 clash-verge Platform/windows',
    );
    expect(normalizeSubscriptionUserAgent('fl_clash/v0.9.4 clash-verge Platform/linux')).toBe(
      'FlClash/v0.9.4 clash-verge Platform/linux',
    );
    expect(
      normalizeSubscriptionUserAgent('ClashX%20Meta/1 CFNetwork/1568.300.101 Darwin/24.4.0'),
    ).toBe('ClashX Meta/1 CFNetwork/1568.300.101 Darwin/24.4.0');
    expect(normalizeSubscriptionUserAgent('Everywhere/1.0 Clash/1.11.0')).toBe('mihomo/1.19.34');
    // From 2.2 each Everywhere core names itself; none is rewritten.
    for (const ua of [
      'clash.meta/1.19.34 mihomo/1.19.34 Everywhere/2.2',
      'SFI/1.14.7 (sing-box 1.14.7; Everywhere/2.2)',
      'Everywhere/2.2',
    ])
      expect(normalizeSubscriptionUserAgent(ua)).toBe(ua);
    // A legacy core keeps its own name: the panel's CLASH template is its answer.
    for (const ua of ['clash', 'Clash/1.18.0', 'clash/v1.18.0', 'ClashX/1.118.0'])
      expect(normalizeSubscriptionUserAgent(ua)).toBe(ua);
  });

  test('leaves recognized sing-box clients and every other UA untouched', () => {
    for (const ua of [
      'SFA/1.12.0 sing-box',
      'SFI/1.11.0 (sing-box 1.11.0)',
      'SFM/1.11.0',
      'SFT/1.11.0',
      'v2rayNG/1.8.29',
      'Karing/1.0 (sing-box 1.12.0)', // sing-box-cored but has its own template
      'Happ/2.0',
      'Clash/1.0',
      'SFL unrelated-client',
      'CustomApp (sing-box 1.14.0)',
    ]) {
      expect(normalizeSubscriptionUserAgent(ua)).toBe(ua);
    }
    expect(normalizeSubscriptionUserAgent(undefined)).toBeUndefined();
    expect(normalizeSubscriptionUserAgent('')).toBe('');
  });
});

describe('remnawaveFetchSubscription', () => {
  test('fetches the backend-provided public subscription URL (no admin token), forwards UA', async () => {
    mockFetch(
      () =>
        new Response('vmess://node\n', { status: 200, headers: { 'content-type': 'text/yaml' } }),
    );
    const out = await remnawaveFetchSubscription(
      cfg,
      'short123',
      'Clash/1.0',
      'https://panel.internal/happ/short123',
    );
    expect(out).toEqual({ content: 'vmess://node\n', contentType: 'text/yaml', headers: {} });
    expect(calls[0]!.path).toBe('/happ/short123'); // the provided URL, not the admin API
    // The subscription URL is a public capability — the admin Bearer is NOT sent.
    expect(calls[0]!.headers.authorization).toBeUndefined();
    expect(calls[0]!.headers['user-agent']).toBe('Clash/1.0');
  });

  test('forwards the NORMALIZED UA for unrecognized sing-box clients (SFL)', async () => {
    mockFetch(() => new Response('{"outbounds":[]}', { status: 200 }));
    await remnawaveFetchSubscription(
      cfg,
      'short123',
      'SFL/1.14.0-beta.17 sing-box 1.13.0',
      'https://panel.internal/s/short123',
    );
    expect(calls[0]!.headers['user-agent']).toBe('SFA/1.13.0 (sing-box 1.13.0)');
  });

  test('captures the allowlisted subscription metadata headers (userinfo + update interval)', async () => {
    mockFetch(
      () =>
        new Response('vmess://node\n', {
          status: 200,
          headers: {
            'content-type': 'text/yaml',
            'subscription-userinfo': 'upload=0; download=10; total=100; expire=0',
            'profile-update-interval': '12',
            // The backend's own title: FCP sets the title itself (subscription.siteName).
            'profile-title': 'base64:UmVtbmF3YXZl',
            'x-internal': 'must-be-dropped', // not allowlisted
          },
        }),
    );
    const out = await remnawaveFetchSubscription(
      cfg,
      'short123',
      'Clash/1.0',
      'https://panel.internal/s/x',
    );
    expect(out.headers).toEqual({
      'subscription-userinfo': 'upload=0; download=10; total=100; expire=0',
      'profile-update-interval': '12',
    });
  });

  test('falls back to /api/sub/<shortId> when no subscription URL is given', async () => {
    mockFetch(() => new Response('payload', { status: 200 }));
    await remnawaveFetchSubscription(cfg, 'short123');
    expect(calls[0]!.path).toBe('/api/sub/short123');
    expect(calls[0]!.headers.authorization).toBeUndefined();
  });

  test('a stored OFF-ORIGIN subscription URL is re-pinned, never fetched (Review D-#4)', async () => {
    mockFetch(() => new Response('payload', { status: 200 }));
    await remnawaveFetchSubscription(
      cfg,
      'short123',
      undefined,
      'http://169.254.169.254/latest/meta-data',
    );
    expect(calls[0]!.path).toBe('/api/sub/short123'); // the backend-origin fallback
  });

  test('a baseUrl path prefix is preserved on every API call (Review D-#11)', async () => {
    const subpathCfg: RemnawaveConfig = { ...cfg, baseUrl: 'https://panel.internal/panel/' };
    mockFetch(() => jsonRes(userObj()));
    await remnawaveGetUser(subpathCfg, UUID);
    expect(calls[0]!.path).toBe(`/panel/api/users/${UUID}`);
  });

  test('defaults content-type to text/plain when the response omits the header', async () => {
    // A bare Response auto-stamps text/plain;charset=UTF-8, so hand-roll one with
    // no content-type to exercise the `?? 'text/plain'` fallback.
    const noCt = {
      ok: true,
      status: 200,
      body: new Response('payload').body,
      headers: { get: () => null },
    } as unknown as Response;
    mockFetch(() => noCt);
    const out = await remnawaveFetchSubscription(cfg, 'short123');
    expect(out).toEqual({ content: 'payload', contentType: 'text/plain', headers: {} });
  });
});

describe('never following a redirect, never buffering a huge answer', () => {
  test('a redirect on the subscription URL is an error, and the redirect is not followed', async () => {
    let fetches = 0;
    let redirectMode: RequestRedirect | undefined;
    vi.stubGlobal(
      'fetch',
      vi.fn(async (_input: string | URL, init: RequestInit = {}) => {
        fetches++;
        redirectMode = init.redirect;
        return new Response(null, {
          status: 302,
          headers: { location: 'http://169.254.169.254/latest/user-data' },
        });
      }),
    );
    await expect(remnawaveFetchSubscription(cfg, 'short123')).rejects.toThrow(/302/);
    expect(fetches).toBe(1);
    expect(redirectMode).toBe('manual');
  });

  test('a redirect on an API call is an error, and the bearer token goes nowhere else', async () => {
    mockFetch(() => new Response(null, { status: 307, headers: { location: 'https://x.test/' } }));
    await expect(remnawaveHealth(cfg)).rejects.toThrow(/307/);
    expect(calls).toHaveLength(1);
  });

  test('an oversized subscription body is refused', async () => {
    mockFetch(
      () =>
        new Response('x', {
          status: 200,
          headers: { 'content-length': String(64 * 1024 * 1024) },
        }),
    );
    await expect(remnawaveFetchSubscription(cfg, 'short123')).rejects.toThrow(/oversized/);
  });
});

describe('remnawaveHealth / remnawaveTestConnection', () => {
  // Version-neutral: the by-username route is identical on 2.x and 3.x, while
  // `/api/users/{id}` 400s on whichever version the id shape doesn't match.
  const PROBE = '/api/users/by-username/fcp-health-probe-absent';

  test('treats 404 (well-formed but absent username) as reachable + authed', async () => {
    mockFetch(() => new Response(null, { status: 404 }));
    const h = await remnawaveHealth(cfg);
    // P2: Remnawave has no cheap key count, so health returns null (the
    // healthcheck then preserves the locally-bumped estimate).
    expect(h.keyCount).toBeNull();
    expect(typeof h.rttMs).toBe('number');
    expect(calls[0]!.path).toBe(PROBE);
    expect(calls[0]!.headers.authorization).toBe('Bearer SECRET_TOKEN_DO_NOT_LEAK');
  });

  test('treats a 2xx as healthy', async () => {
    mockFetch(() => jsonRes({}));
    await expect(remnawaveHealth(cfg)).resolves.toMatchObject({ keyCount: null });
  });

  test('throws on a 401 (bad credentials)', async () => {
    mockFetch(() => new Response(null, { status: 401 }));
    await expect(remnawaveHealth(cfg)).rejects.toBeInstanceOf(Error);
  });

  test('testConnection maps 404 -> ok and 401 -> error with the status', async () => {
    mockFetch(() => new Response(null, { status: 404 }));
    expect(await remnawaveTestConnection(cfg)).toEqual({ ok: true, keyCount: 0 });
    mockFetch(() => new Response(null, { status: 401 }));
    expect(await remnawaveTestConnection(cfg)).toEqual({
      ok: false,
      error: 'Remnawave returned HTTP 401',
    });
  });
});

/**
 * Remnawave 3.x: the user uuid is gone; users are addressed by their numeric
 * `id`. The provider infers the contract from the raw id's shape — an integer
 * string is 3.x, anything else goes out on the 2.x (uuid) shapes — so both
 * backend generations are driven by the same code (docs/backends.md).
 */
describe('Remnawave 3.x contract (numeric user ids)', () => {
  /** A 3.x user: numeric id, NO uuid, onlineAt nested under userTraffic. */
  function user3(over: Record<string, unknown> = {}): Record<string, unknown> {
    const { uuid: _drop, ...rest } = userObj();
    void _drop;
    return {
      ...rest,
      id: 42,
      userTraffic: { usedTrafficBytes: 512, onlineAt: '2026-09-01T00:00:00.000Z' },
      ...over,
    };
  }

  test('issue maps the numeric id (as a string) when the response has no uuid', async () => {
    mockFetch(() => jsonRes({ response: user3() }));
    const issued = await remnawaveIssueUser(cfg, {
      username: 'fs_user',
      trafficLimitBytes: 1000,
      expireAt: null,
      tag: 'free',
    });
    expect(issued.backendUserId).toBe('42');
    expect(issued.backendShortId).toBe('short123');
  });

  test('issue still prefers the uuid on a 2.x response that also carries an id', async () => {
    mockFetch(() => jsonRes({ response: userObj({ id: 7 }) }));
    const issued = await remnawaveIssueUser(cfg, {
      username: 'fs_user',
      trafficLimitBytes: 1000,
      expireAt: null,
      tag: 'free',
    });
    expect(issued.backendUserId).toBe(UUID);
  });

  test('a user with neither uuid nor id is a schema mismatch (never a guess)', async () => {
    mockFetch(() => jsonRes({ response: user3({ id: undefined }) }));
    await expect(
      remnawaveIssueUser(cfg, {
        username: 'fs_user',
        trafficLimitBytes: 1,
        expireAt: null,
        tag: 'x',
      }),
    ).rejects.toThrow(/schema mismatch/);
  });

  test('get uses the numeric id on both the user and the hwid path, reads nested onlineAt', async () => {
    mockFetch((path) =>
      path.startsWith('/api/hwid/')
        ? jsonRes({ response: { devices: [] } })
        : jsonRes({ response: user3() }),
    );
    const state = await remnawaveGetUser(cfg, '42');
    expect(calls.map((c) => c.path)).toEqual(['/api/users/42', '/api/hwid/devices/42']);
    expect(state.usedTrafficBytes).toBe(512);
    expect(state.onlineAt).toBe('2026-09-01T00:00:00.000Z');
  });

  test('update seeds the body with a JSON-number `id`, not `uuid`', async () => {
    mockFetch(() => jsonRes({ response: user3() }));
    await remnawaveUpdateUser(cfg, '42', { trafficLimitBytes: 5 });
    expect(calls[0]!.method).toBe('PATCH');
    expect(calls[0]!.path).toBe('/api/users');
    expect(calls[0]!.body).toMatchObject({ id: 42, trafficLimitBytes: 5 });
    expect(calls[0]!.body).not.toHaveProperty('uuid');
  });

  test('a 2.x uuid key still seeds `uuid` (mixed fleets mid-upgrade)', async () => {
    mockFetch(() => jsonRes({ response: userObj() }));
    await remnawaveUpdateUser(cfg, UUID, { trafficLimitBytes: 5 });
    expect(calls[0]!.body).toMatchObject({ uuid: UUID });
    expect(calls[0]!.body).not.toHaveProperty('id');
  });

  test('status / reset / delete take the numeric id in the path', async () => {
    mockFetch(() => jsonRes({ response: user3() }));
    await remnawaveSetStatus(cfg, '42', false);
    await remnawaveResetTraffic(cfg, '42');
    await remnawaveDeleteUser(cfg, '42');
    expect(calls.map((c) => `${c.method} ${c.path}`)).toEqual([
      'POST /api/users/42/actions/disable',
      'POST /api/users/42/actions/reset-traffic',
      'DELETE /api/users/42',
    ]);
  });

  test('device revoke sends `userId` (number) on 3.x and `userUuid` on 2.x', async () => {
    mockFetch(() => jsonRes({ response: { devices: [] } }));
    await remnawaveDeleteDevice(cfg, '42', 'hw-1');
    expect(calls[0]!.body).toEqual({ userId: 42, hwid: 'hw-1' });
    await remnawaveDeleteDevice(cfg, UUID, 'hw-1');
    expect(calls[1]!.body).toEqual({ userUuid: UUID, hwid: 'hw-1' });
  });

  test('bulk update splits a mixed chunk into a `uuids` call and a `userIds` call', async () => {
    mockFetch(() => jsonRes({ response: { affectedRows: 2 } }));
    await remnawaveBulkUpdateTrafficLimit(cfg, [UUID, '42', '7'], 999);
    expect(calls).toHaveLength(2);
    expect(calls[0]!.body).toEqual({ uuids: [UUID], fields: { trafficLimitBytes: 999 } });
    expect(calls[1]!.body).toEqual({ userIds: [42, 7], fields: { trafficLimitBytes: 999 } });
  });

  test('bulk update with only one shape makes exactly one call; empty makes none', async () => {
    mockFetch(() => jsonRes({ response: { affectedRows: 1 } }));
    await remnawaveBulkUpdateTrafficLimit(cfg, ['42'], 1);
    expect(calls).toHaveLength(1);
    expect(calls[0]!.body).toEqual({ userIds: [42], fields: { trafficLimitBytes: 1 } });
    await remnawaveBulkUpdateTrafficLimit(cfg, [], 1);
    expect(calls).toHaveLength(1);
  });

  test('resolve-by-shortUuid returns the numeric id on 3.x, the uuid on 2.x, null on 404', async () => {
    mockFetch(() => jsonRes({ response: user3() }));
    expect(await remnawaveResolveUserIdByShortUuid(cfg, 'short123')).toBe('42');
    expect(calls[0]!.path).toBe('/api/users/by-short-uuid/short123');
    mockFetch(() => jsonRes({ response: userObj() }));
    expect(await remnawaveResolveUserIdByShortUuid(cfg, 'short123')).toBe(UUID);
    mockFetch(() => new Response(null, { status: 404 }));
    expect(await remnawaveResolveUserIdByShortUuid(cfg, 'gone')).toBeNull();
    mockFetch(() => new Response(null, { status: 500 }));
    await expect(remnawaveResolveUserIdByShortUuid(cfg, 'x')).rejects.toThrow();
  });

  test('orphan cleanup after an ambiguous create deletes by the 3.x id', async () => {
    mockFetch((path, method) => {
      if (method === 'POST' && path === '/api/users') return new Response('boom', { status: 502 });
      if (path.startsWith('/api/users/by-username/')) return jsonRes({ response: user3() });
      return jsonRes({});
    });
    await expect(
      remnawaveIssueUser(cfg, {
        username: 'fs_user',
        trafficLimitBytes: 1,
        expireAt: null,
        tag: 'x',
      }),
    ).rejects.toThrow();
    expect(calls.some((c) => c.method === 'DELETE' && c.path === '/api/users/42')).toBe(true);
  });

  test('an empty 2xx body (3.x bulk/update 202, DELETE 204) is success, not a JSON error', async () => {
    mockFetch((path, method) =>
      method === 'DELETE'
        ? new Response(null, { status: 204 })
        : path.endsWith('/bulk/update')
          ? new Response('', { status: 202 })
          : jsonRes({ response: user3() }),
    );
    await expect(remnawaveDeleteUser(cfg, '42')).resolves.toBeUndefined();
    await expect(remnawaveBulkUpdateTrafficLimit(cfg, ['42'], 1)).resolves.toBeUndefined();
  });

  test('a non-empty 2xx body that is not JSON is a hard error (never a guess)', async () => {
    mockFetch(() => new Response('<html>login</html>', { status: 200 }));
    await expect(remnawaveGetUser(cfg, '42')).rejects.toThrow(/non-JSON/);
  });

  test('remnawaveMajorVersion parses the recap semver', () => {
    expect(remnawaveMajorVersion('3.4.2')).toBe(3);
    expect(remnawaveMajorVersion('v2.8.1')).toBe(2);
    expect(remnawaveMajorVersion('dev')).toBeNull();
  });
});

describe('error redaction', () => {
  test('an upstream error never leaks the apiToken or the base URL host', async () => {
    mockFetch(() => new Response('upstream boom', { status: 500 }));
    let err: unknown;
    try {
      await remnawaveGetUser(cfg, UUID);
    } catch (e) {
      err = e;
    }
    expect(err).toBeInstanceOf(Error);
    const meta = (err as { meta?: unknown }).meta;
    const blob = `${(err as Error).message} ${JSON.stringify(meta ?? {})}`;
    expect(blob).not.toContain('SECRET_TOKEN_DO_NOT_LEAK');
    expect(blob).not.toContain('panel.internal');
    // The path alone is safe and useful for debugging.
    expect((err as Error).message).toContain(`/api/users/${UUID}`);
  });

  // A config profile carries the REALITY private key, the short ids and the
  // client list, and a backend rejection can echo what was submitted. Every
  // config-profile call is therefore SENSITIVE: status + path, nothing else.
  const KEY = 'REALITY_PRIVATE_KEY_DO_NOT_LEAK';
  const profile = {
    uuid: 'p-1',
    name: 'Default',
    config: {
      log: { loglevel: 'info' },
      inbounds: [
        { tag: 'r', streamSettings: { realitySettings: { privateKey: KEY, shortIds: ['ab12'] } } },
      ],
    },
  };

  test('a rejected config-profile PATCH never echoes the submitted config', async () => {
    mockFetch((path, method) => {
      if (method === 'PATCH')
        return new Response(`invalid config: {"privateKey":"${KEY}"}`, { status: 400 });
      if (path === '/api/config-profiles') return jsonRes({ response: [profile] });
      return jsonRes({ response: profile });
    });
    const report = await remnawaveHardenLogging(cfg, { dryRun: false });
    const blob = JSON.stringify(report);
    expect(report.profiles[0].error).toBe('Remnawave 400 on /api/config-profiles');
    expect(blob).not.toContain(KEY);
    expect(blob).not.toContain('ab12');
  });

  test('a failed config-profile read carries no body slice in the message or the meta', async () => {
    mockFetch((path) => {
      if (path === '/api/nodes')
        return jsonRes({
          response: [
            { uuid: 'n-1', configProfile: { activeConfigProfileUuid: 'p-1', activeInbounds: [] } },
          ],
        });
      return new Response(`boom {"privateKey":"${KEY}"}`, { status: 500 });
    });
    let err: unknown;
    try {
      await remnawaveListNodeInbounds(cfg, 'n-1');
    } catch (e) {
      err = e;
    }
    expect(err).toBeInstanceOf(Error);
    const blob = `${(err as Error).message} ${JSON.stringify((err as { meta?: unknown }).meta ?? {})}`;
    expect(blob).not.toContain(KEY);
    expect((err as Error).message).toBe('Remnawave 500 on /api/config-profiles/p-1');
  });

  test('a config-profile schema mismatch names the failing paths only', async () => {
    mockFetch((path) => {
      if (path === '/api/config-profiles') return jsonRes({ response: [profile] });
      // `name` is the wrong type; the received value must not be quoted.
      return jsonRes({ response: { uuid: 'p-1', name: { leaked: KEY }, config: {} } });
    });
    const report = await remnawaveHardenLogging(cfg, { dryRun: true });
    expect(report.profiles[0].error).toBe(
      'Remnawave schema mismatch on /api/config-profiles/p-1 (name)',
    );
    expect(JSON.stringify(report)).not.toContain(KEY);
  });

  test("a non-sensitive call still reports the backend's own error text", async () => {
    mockFetch(() => new Response('User not found', { status: 404 }));
    await expect(remnawaveGetUser(cfg, UUID)).rejects.toThrow(/User not found/);
  });
});

describe('hosts + node inventory (origin edges)', () => {
  const hostRow = {
    uuid: 'h-1',
    remark: 'node-a-relay-a1',
    address: '192.0.2.10',
    port: 443,
    sni: 'www.example',
    isDisabled: false,
    inbound: { configProfileUuid: 'cp-1', configProfileInboundUuid: 'in-1' },
    fingerprint: 'chrome',
  };

  test('remnawaveListHosts tolerates a bare array and a {hosts} wrapper', async () => {
    mockFetch(() => jsonRes({ response: [hostRow] }));
    const a = await remnawaveListHosts(cfg);
    expect(a).toEqual([
      {
        uuid: 'h-1',
        remark: 'node-a-relay-a1',
        address: '192.0.2.10',
        port: 443,
        sni: 'www.example',
        host: null,
        isDisabled: false,
        inbound: { configProfileUuid: 'cp-1', configProfileInboundUuid: 'in-1' },
      },
    ]);
    expect(calls[0]).toMatchObject({ path: '/api/hosts', method: 'GET' });
    mockFetch(() => jsonRes({ response: { hosts: [hostRow] } }));
    const b = await remnawaveListHosts(cfg);
    expect(b).toHaveLength(1);
  });

  test('remnawaveUpdateHost PATCHes /api/hosts with the uuid IN THE BODY; absent fields are omitted', async () => {
    mockFetch(() => jsonRes({ response: { ...hostRow, address: '203.0.113.5' } }));
    await remnawaveUpdateHost(cfg, { uuid: 'h-1', address: '203.0.113.5', port: 443 });
    expect(calls[0]).toMatchObject({
      path: '/api/hosts',
      method: 'PATCH',
      body: { uuid: 'h-1', address: '203.0.113.5', port: 443 },
    });
    // An absent sni/host leaves the backend's value alone: it is not in the body.
    expect(Object.keys(calls[0].body ?? {}).sort()).toEqual(['address', 'port', 'uuid']);
  });

  test('remnawaveUpdateHost sets sni/host, and CLEARS them as empty strings (never null)', async () => {
    mockFetch(() => jsonRes({ response: hostRow }));
    await remnawaveUpdateHost(cfg, {
      uuid: 'h-1',
      address: 'cdn.example',
      port: 443,
      sni: 'cdn.example',
      host: 'cdn.example',
    });
    expect(calls[0].body).toMatchObject({ sni: 'cdn.example', host: 'cdn.example' });
    calls.length = 0;
    mockFetch(() => jsonRes({ response: hostRow }));
    // The backend's update DTO validates these as optional STRINGS: a null would
    // 400 and reject the whole PATCH, losing the address move with it.
    await remnawaveUpdateHost(cfg, {
      uuid: 'h-1',
      address: '203.0.113.5',
      port: 443,
      sni: null,
      host: null,
    });
    expect(calls[0].body).toMatchObject({ sni: '', host: '' });
  });

  test("listHosts reads '' and null alike: both mean the Host carries no name", async () => {
    mockFetch(() => jsonRes({ response: [{ ...hostRow, sni: '', host: '' }] }));
    const rows = await remnawaveListHosts(cfg);
    expect(rows[0].sni).toBeNull();
    expect(rows[0].host).toBeNull();
  });

  test('remnawaveUpdateHost surfaces a backend error without the URL host', async () => {
    mockFetch(() => new Response('nope', { status: 400 }));
    await expect(
      remnawaveUpdateHost(cfg, { uuid: 'h-1', address: '203.0.113.5', port: 443 }),
    ).rejects.toThrow(/400 on \/api\/hosts/);
  });

  test("remnawaveGetNodeInventory reads each node's Xray version (3.x `versions.xray`, 2.x `xrayVersion`)", async () => {
    mockFetch(() =>
      jsonRes({
        response: [
          { uuid: 'n-1', name: 'a', versions: { xray: '26.7.28', node: '3.4.2' } },
          { uuid: 'n-2', name: 'b', xrayVersion: '25.10.15' },
          // A node that has not answered yet: no version known.
          { uuid: 'n-3', name: 'c', versions: null },
        ],
      }),
    );
    const rows = await remnawaveGetNodeInventory(cfg);
    expect(rows.map((r) => r.xrayVersion)).toEqual(['26.7.28', '25.10.15', undefined]);
  });

  test("remnawaveGetNodeInventory reads each node's CPU: 5-minute load + cores, loosely", async () => {
    const system = (loadAvg: unknown, cpus: unknown) => ({
      info: { arch: 'x64', cpus, cpuModel: 'x', memoryTotal: 1 },
      stats: { memoryFree: 1, memoryUsed: 1, uptime: 1, loadAvg, interface: null },
    });
    mockFetch(() =>
      jsonRes({
        response: [
          { uuid: 'n-1', name: 'a', system: system([3.1, 2.4, 1.9], 4) },
          { uuid: 'n-2', name: 'b', system: system([0.5], 2) }, // only one figure
          { uuid: 'n-3', name: 'c', system: null }, // disconnected
          { uuid: 'n-4', name: 'd', system: system('busy', 4) }, // odd shape
          { uuid: 'n-5', name: 'e', system: system([1, 1, 1], 0) }, // no cores
          { uuid: 'n-6', name: 'f' }, // older panel: no field at all
        ],
      }),
    );
    const rows = await remnawaveGetNodeInventory(cfg);
    expect(rows.map((r) => [r.cpuLoad5, r.cpuCores])).toEqual([
      [2.4, 4],
      [0.5, 2],
      [undefined, undefined],
      [undefined, undefined],
      [undefined, undefined],
      [undefined, undefined],
    ]);
  });

  test('remnawaveGetNodeInventory maps /api/nodes rows (name falls back to uuid)', async () => {
    mockFetch(() =>
      jsonRes({
        response: [
          { uuid: 'n-1', name: 'node-a', isConnected: true, isDisabled: false, usersOnline: 7 },
          { uuid: 'n-2', isConnected: true, isDisabled: true, usersOnline: 3 },
          { uuid: 'n-3', name: 'node-c', isConnected: false },
        ],
      }),
    );
    const rows = await remnawaveGetNodeInventory(cfg);
    expect(rows).toEqual([
      { nodeUuid: 'n-1', name: 'node-a', usersOnline: 7, online: true, disabled: false },
      // Disabled: offline on purpose, and said so (an offline alert skips it).
      { nodeUuid: 'n-2', name: 'n-2', usersOnline: 3, online: false, disabled: true },
      { nodeUuid: 'n-3', name: 'node-c', usersOnline: 0, online: false, disabled: false },
    ]);
  });
});
