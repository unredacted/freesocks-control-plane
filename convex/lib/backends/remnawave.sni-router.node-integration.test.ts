// @vitest-environment node
/**
 * NODE-SIDE CONTRACT of the per-name cover-site router (lib/backend/sniRouter.ts,
 * docs/edges.md "A list with a site per name"), on a live Remnawave backend
 * with a backend-managed node running the fleet's Xray
 * (docker-compose.remnawave-node-test.yml, `--profile router`). The gates it
 * must show before the router is switched on anywhere:
 *
 *  1. the backend accepts and the node applies the user-less dokodemo inbound;
 *  2. a plain handshake presenting name A gets A's certificate, B gets B's, and
 *     an unlisted name gets the default site's (read from the certificate);
 *  3. an authenticated member connection works through the router;
 *  4. the guard keeps BOTH outbounds from dialing a name that resolves to
 *     127.0.0.1, ::1, a private v4 or v6 site, or the node's own address,
 *     while without the guard each of them answers (the control);
 *  5. the upstream port is 443, not the router's loopback port;
 *  6. a router port already taken on the node fails the bind (what the
 *     automatic revert reacts to), and the revert write brings the node back;
 *  7. turning it off restores the original target with members still served;
 *  8. an egress write on the same profile leaves the transport's receipt
 *     scope as it was, and the router working beside it; a block an earlier
 *     release wrote (a nested `socks` outbound, which Xray 26.12.22 refuses)
 *     is replaced, and the node serves again.
 *
 * The automatic revert itself (FCP noticing a node that did not come back) is
 * FCP's state machine, covered by convex/sniRouter.test.ts; here the node's
 * side of it is shown. Run via `bun run test:integration:remnawave-node
 * convex/lib/backends/remnawave.sni-router.node-integration.test.ts`. Fixture
 * names are `*.example` only.
 */
import { execFile, execFileSync } from 'node:child_process';
import { generateKeyPairSync, randomUUID } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { promisify } from 'node:util';
import { afterAll, describe, expect, test } from 'vitest';
import { PROVIDERS } from './registry';
import type { RouterDesired } from '../backend/sniRouter';

const BASE_URL = process.env.REMNAWAVE_TEST_URL;
const API_TOKEN = process.env.REMNAWAVE_TEST_TOKEN;
const ENABLED = process.env.REMNAWAVE_TEST_NODE === '1' && !!BASE_URL && !!API_TOKEN;

const run = promisify(execFile);
const COMPOSE = [
  'compose',
  '-f',
  'docker-compose.remnawave-test.yml',
  '-f',
  'docker-compose.remnawave-node-test.yml',
];
const docker = (...args: string[]) =>
  execFileSync('docker', args, {
    encoding: 'utf8',
    timeout: 120_000,
    stdio: ['ignore', 'pipe', 'pipe'],
  });

async function api(method: string, path: string, body?: unknown) {
  const res = await fetch(new URL(`/api/${path}`, BASE_URL), {
    method,
    headers: { authorization: `Bearer ${API_TOKEN}`, 'content-type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
    signal: AbortSignal.timeout(60_000),
  });
  const text = await res.text();
  let json: any;
  try {
    json = text.trim() ? JSON.parse(text) : undefined;
  } catch {
    json = undefined;
  }
  return { status: res.status, data: json && 'response' in json ? json.response : json };
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
async function until<T>(read: () => Promise<T | null | false>, ms: number, every = 1000) {
  const end = Date.now() + ms;
  for (;;) {
    const v = await read().catch(() => null);
    if (v) return v;
    if (Date.now() > end) return null;
    await sleep(every);
  }
}

const keys = generateKeyPairSync('x25519');
const PRIVATE_KEY = keys.privateKey
  .export({ type: 'pkcs8', format: 'der' })
  .subarray(-32)
  .toString('base64url');
const PUBLIC_KEY = keys.publicKey
  .export({ type: 'spki', format: 'der' })
  .subarray(-32)
  .toString('base64url');
const SHORT_ID = '0123456789abcdef';
const TAG = `fcp-rt-${randomUUID().slice(0, 8)}`;
const PORT = 9643;
const ROUTER_PORT = 10400;
const ORIGINAL = 'cover.example:443';
const NODE_ADDRESS = '11.11.11.10';
/** Names that resolve, on the node, to where the guard must never let the router dial. */
const FORBIDDEN = [
  'loop4.example',
  'loop6.example',
  'priv4.example',
  'priv6.example',
  'own.example',
];
const LISTED = ['a.example', 'b.example', ...FORBIDDEN];
const KEY = 'node-integration-digest-key';
const cfg = () => ({
  type: 'remnawave' as const,
  baseUrl: BASE_URL!,
  apiToken: API_TOKEN!,
  timeoutMs: 20_000,
});

const router = (over: Partial<RouterDesired> = {}): RouterDesired => ({
  port: ROUTER_PORT,
  upstreamPort: 443,
  defaultHost: 'cover.example',
  defaultPort: 443,
  names: LISTED,
  guardAddresses: [NODE_ADDRESS],
  ...over,
});

/**
 * The names on the certificate the NODE presents for `sni` to a plain
 * (unauthenticated) TLS 1.3 handshake from the data network: which site
 * REALITY's target, the router, connected to. Empty: no certificate came back
 * (refused, or held by the guard).
 */
async function certNames(sni: string): Promise<string[]> {
  const script =
    `timeout 10 openssl s_client -connect rw-test-node:${PORT} -servername ${sni} -tls1_3 ` +
    '</dev/null 2>/dev/null | openssl x509 -noout -ext subjectAltName 2>/dev/null';
  try {
    const { stdout } = await run(
      'docker',
      [
        'run',
        '--rm',
        '--network',
        'rw-node-test_rw-node-data',
        '--entrypoint',
        'sh',
        'alpine/openssl',
        '-c',
        script,
      ],
      { timeout: 60_000 },
    );
    return [...stdout.matchAll(/DNS:([a-z0-9.-]+)/g)].map((m) => m[1]!);
  } catch {
    return [];
  }
}

/** Start the client: port 18100 is an authenticated session presenting `sni`. */
function startClient(vlessUuid: string, sni: string) {
  writeFileSync(
    '.cache/remnawave-node-test/client.json',
    JSON.stringify({
      log: { loglevel: 'warning' },
      inbounds: [
        {
          tag: 'in',
          listen: '0.0.0.0',
          port: 18100,
          protocol: 'dokodemo-door',
          settings: { address: 'rw-test-origin', port: 80, network: 'tcp' },
        },
      ],
      outbounds: [
        {
          tag: 'out',
          protocol: 'vless',
          settings: {
            vnext: [
              {
                address: 'rw-test-node',
                port: PORT,
                users: [{ id: vlessUuid, encryption: 'none', flow: 'xtls-rprx-vision' }],
              },
            ],
          },
          streamSettings: {
            network: 'tcp',
            security: 'reality',
            realitySettings: {
              serverName: sni,
              fingerprint: 'chrome',
              publicKey: PUBLIC_KEY,
              shortId: SHORT_ID,
            },
          },
        },
      ],
    }),
  );
  docker(...COMPOSE, '--profile', 'client', 'up', '-d', '--force-recreate', 'rw-test-client');
}

async function connects(): Promise<boolean> {
  try {
    const res = await fetch('http://127.0.0.1:18100/', { signal: AbortSignal.timeout(8000) });
    return (await res.text()).includes('through-the-tunnel');
  } catch {
    return false;
  }
}

describe.skipIf(!ENABLED)('cover-site router on a managed node (integration)', () => {
  const created = { users: [] as string[], nodes: [] as string[], squads: [] as string[] };
  const profiles: string[] = [];
  const observed: Record<string, unknown> = {};
  let profileUuid = '';
  let nodeUuid = '';
  let vlessUuid = '';
  const w = () => PROVIDERS.remnawave.backendWrites!;

  afterAll(async () => {
    console.info(`[sni-router] observed ${JSON.stringify(observed)}`);
    writeFileSync(
      '.cache/remnawave-node-test/router-observed.json',
      JSON.stringify(observed, null, 2),
    );
    try {
      docker('rm', '-f', 'rw-test-router-blocker');
    } catch {
      /* not running */
    }
    if (process.env.RW_TEST_KEEP === '1') return;
    for (const u of created.users) await api('DELETE', `users/${u}`);
    for (const u of created.nodes) await api('DELETE', `nodes/${u}`);
    for (const u of created.squads) await api('DELETE', `internal-squads/${u}`);
    for (const u of profiles) await api('DELETE', `config-profiles/${u}`);
  });

  const nodeRow = async () => (await api('GET', `nodes/${nodeUuid}`)).data;
  const rawConfig = async () => (await api('GET', `config-profiles/${profileUuid}`)).data.config;

  /** Wait until the node has applied a write made after `before` and is connected. */
  async function applied(before: string | undefined) {
    const row = await until(
      async () => {
        const n = await nodeRow();
        return n?.lastStatusChange !== before && n?.isConnected ? n : null;
      },
      120_000,
      1000,
    );
    await sleep(3000);
    return row;
  }

  /** FCP's own router edit (`setSniRouter`), through the provider exactly as the ledger sends it. */
  async function setRouter(desired: RouterDesired | null, owned: boolean) {
    const ops = [
      {
        op: 'setSniRouter' as const,
        inboundTag: TAG,
        target: desired ? `127.0.0.1:${desired.port}` : ORIGINAL,
        names: LISTED,
        router: desired,
        owned,
      },
    ];
    const preview = await w().previewProfilePatch(cfg(), profileUuid, ops, KEY);
    const before = (await nodeRow())?.lastStatusChange;
    const sent = await w().applyProfilePatch(cfg(), profileUuid, ops, preview.baseToken, KEY);
    expect(sent).toEqual({ sent: true });
    const after = await w().readProfile(cfg(), profileUuid, KEY);
    expect(after.changeToken).toBe(preview.expectedToken);
    return { preview, before };
  }

  /** An operator's raw edit of the config (the control: the router WITHOUT its guard). */
  async function rawWrite(edit: (c: any) => void) {
    const c = await rawConfig();
    edit(c);
    const before = (await nodeRow())?.lastStatusChange;
    const r = await api('PATCH', 'config-profiles', { uuid: profileUuid, config: c });
    expect(r.status).toBe(200);
    await applied(before);
  }
  const unguard = (c: any) => {
    for (const o of c.outbounds)
      if (String(o.tag).startsWith('fcpsni-')) delete o.settings.finalRules;
  };

  test('setup: a REALITY transport with a static cover site serves a member', async () => {
    const profile = await api('POST', 'config-profiles', {
      name: `FCP router ${TAG}`,
      config: {
        log: { loglevel: 'warning' },
        inbounds: [
          {
            tag: TAG,
            port: PORT,
            protocol: 'vless',
            settings: { clients: [], decryption: 'none' },
            streamSettings: {
              network: 'tcp',
              security: 'reality',
              realitySettings: {
                target: ORIGINAL,
                serverNames: LISTED,
                privateKey: PRIVATE_KEY,
                shortIds: [SHORT_ID],
              },
            },
          },
        ],
        outbounds: [{ protocol: 'freedom', tag: 'DIRECT' }],
      },
    });
    expect(profile.status).toBe(201);
    profileUuid = profile.data.uuid;
    profiles.push(profileUuid);
    const inboundUuid = profile.data.inbounds[0].uuid;
    const squad = await api('POST', 'internal-squads', { name: TAG, inbounds: [inboundUuid] });
    expect(squad.status).toBe(201);
    created.squads.push(squad.data.uuid);
    const user = await api('POST', 'users', {
      username: `fcp_router_${Date.now()}`,
      expireAt: '2099-01-01T00:00:00.000Z',
      trafficLimitBytes: 0,
      trafficLimitStrategy: 'NO_RESET',
      activeInternalSquads: [squad.data.uuid],
    });
    expect(user.status).toBe(201);
    created.users.push(user.data.uuid ?? String(user.data.id));
    vlessUuid = user.data.vlessUuid;
    const node = await api('POST', 'nodes', {
      name: TAG,
      address: 'rw-test-node',
      port: 2222,
      configProfile: { activeConfigProfileUuid: profileUuid, activeInbounds: [inboundUuid] },
    });
    expect(node.status).toBe(201);
    nodeUuid = node.data.uuid;
    created.nodes.push(nodeUuid);
    const up = await until(
      async () => ((await nodeRow())?.isConnected ? true : null),
      120_000,
      2000,
    );
    expect(up, 'the node never connected').toBe(true);
    startClient(vlessUuid, 'a.example');
    expect(await until(async () => ((await connects()) ? true : null), 60_000, 1500)).toBe(true);
    // Static cover site: every plain handshake gets the cover site's certificate.
    expect(
      await until(async () => ((await certNames('a.example')).length ? true : null), 30_000),
    ).toBe(true);
    expect(await certNames('a.example')).toEqual(['cover.example']);
  });

  test('gates 1, 2, 3, 5: the node applies the router; each name gets its own site', async () => {
    const { before } = await setRouter(router(), false);
    const row = await applied(before);
    observed.routerApplyStatus = (await nodeRow())?.lastStatusMessage ?? null;
    expect(row, 'the node did not come back after the router write').toBeTruthy();
    observed.routerRow = { isConnected: row?.isConnected, xrayUptime: row?.xrayUptime };
    // Gate 1: the backend kept the user-less dokodemo inbound as written.
    const c = await rawConfig();
    const inbound = c.inbounds.find((i: { tag: string }) => i.tag === `fcp-sni-${TAG}`);
    expect(inbound).toMatchObject({
      protocol: 'dokodemo-door',
      listen: '127.0.0.1',
      port: ROUTER_PORT,
      settings: { address: 'cover.example', port: 443, network: 'tcp' },
    });
    // Gate 2 (and 5: the sites listen on 443 only, never on the router's port).
    const a = await until(
      async () => {
        const n = await certNames('a.example');
        return n.length ? n : null;
      },
      60_000,
      2000,
    );
    expect(a).toEqual(['a.example']);
    expect(await certNames('b.example')).toEqual(['b.example']);
    expect(await certNames('unlisted.example')).toEqual(['cover.example']);
    // Gate 3: an authenticated member through the router.
    startClient(vlessUuid, 'b.example');
    expect(await until(async () => ((await connects()) ? true : null), 60_000, 1500)).toBe(true);
  });

  /** The router answers (A gets its own site): a blocked handshake after this is the guard's doing. */
  async function routerUp() {
    const a = await until(
      async () => {
        const n = await certNames('a.example');
        return n.includes('a.example') ? n : null;
      },
      90_000,
      2000,
    );
    expect(a, 'the router never answered after the write').toBeTruthy();
  }
  /** Whether the site behind `sni` answers within 30 s (the unguarded control). */
  const reaches = async (sni: string, host: string) =>
    (await until(
      async () => ((await certNames(sni)).includes(host) ? true : null),
      30_000,
      2000,
    )) === true;

  test('gate 4: the guard holds on the names outbound; without it each place answers', async () => {
    await routerUp();
    const guarded: Record<string, string[]> = {};
    for (const n of FORBIDDEN) guarded[n] = await certNames(n);
    observed.guardDirect = guarded;
    for (const n of FORBIDDEN) expect(guarded[n], n).toEqual([]);
    // The control: the same router with its final rules taken out reaches every one.
    await rawWrite(unguard);
    await routerUp();
    const open: Record<string, boolean> = {};
    for (const n of FORBIDDEN) open[n] = await reaches(n, n);
    observed.unguardedDirect = open;
    for (const n of FORBIDDEN) expect(open[n], n).toBe(true);
  }, 900_000);

  test('gate 4: the guard holds on the default outbound too', async () => {
    const out: Record<string, { guarded: string[]; open: boolean }> = {};
    try {
      for (const host of FORBIDDEN) {
        // FCP's own write puts the guard back (it owns the pieces now).
        const { before } = await setRouter(router({ defaultHost: host }), true);
        await applied(before);
        await routerUp();
        const guarded = await certNames('unlisted.example');
        await rawWrite(unguard);
        await routerUp();
        const open = await reaches('unlisted.example', host);
        out[host] = { guarded, open };
      }
    } finally {
      observed.guardDefault = out;
      const { before } = await setRouter(router(), true);
      await applied(before);
    }
    for (const host of FORBIDDEN) {
      expect(out[host]?.guarded, host).toEqual([]);
      expect(out[host]?.open, host).toBe(true);
    }
  }, 1_800_000);

  test('gate 8: an egress write leaves the receipt scope and the router as they were', async () => {
    const before = await w().readProfile(cfg(), profileUuid, KEY);
    const scope = before.inbounds.find((i) => i.tag === TAG)?.scopeToken;
    expect(scope).toBeTruthy();
    const egress = {
      desired: {
        inboundTags: [TAG],
        rules: ['domain:video.example'],
        dropQuic: true,
        probeUrl: 'https://probe.example/generate_204',
        port: 40000,
      },
      owned: false,
    };
    const preview = await w().previewLoggingPatch(cfg(), profileUuid, KEY, egress);
    expect(preview.egressRefused).toBeUndefined();
    const lastChange = (await nodeRow())?.lastStatusChange;
    const sent = await w().applyLoggingPatch(cfg(), profileUuid, preview.baseToken, KEY, {
      egress,
    });
    expect(sent).toEqual({ sent: true });
    const after = await w().readProfile(cfg(), profileUuid, KEY);
    observed.egressScope = {
      tokenMoved: after.changeToken !== before.changeToken,
      scopeKept: after.inbounds.find((i) => i.tag === TAG)?.scopeToken === scope,
    };
    expect(after.changeToken).not.toBe(before.changeToken);
    expect(after.inbounds.find((i) => i.tag === TAG)?.scopeToken).toBe(scope);
    await applied(lastChange);
    expect(await certNames('a.example')).toEqual(['a.example']);
    // A router write now (owned) keeps egress, and is no change when nothing moved.
    const again = await w().previewProfilePatch(
      cfg(),
      profileUuid,
      [
        {
          op: 'setSniRouter',
          inboundTag: TAG,
          target: `127.0.0.1:${ROUTER_PORT}`,
          names: LISTED,
          router: router(),
          owned: true,
        },
      ],
      KEY,
    );
    observed.routerRewriteAfterEgress = { changed: again.changed, changes: again.changes };
    expect(again.changed).toBe(false);
  });

  test('gate 8: an egress block in the old nested form is replaced and the node serves', async () => {
    const flat = await rawConfig();
    const socks = (c: any) => c.outbounds.find((o: { tag: string }) => o.tag === 'fcpsocks');
    expect(socks(flat).settings).toEqual({ address: '127.0.0.1', port: 40000 });
    const old = structuredClone(flat);
    socks(old).settings = { servers: [{ address: '127.0.0.1', port: 40000 }] };
    const first = (await nodeRow())?.lastStatusChange;
    const wrote = await api('PATCH', 'config-profiles', { uuid: profileUuid, config: old });
    expect(wrote.status).toBe(200);
    // Whether the core still starts on it depends on the node image's Xray.
    await until(
      async () => ((await nodeRow())?.lastStatusChange !== first ? true : null),
      60_000,
      1000,
    );
    await sleep(8000);
    observed.nestedEgress = {
      isConnected: (await nodeRow())?.isConnected,
      serves: (await certNames('a.example')).length > 0,
    };
    const egress = {
      desired: {
        inboundTags: [TAG],
        rules: ['domain:video.example'],
        dropQuic: true,
        probeUrl: 'https://probe.example/generate_204',
        port: 40000,
      },
      owned: true,
    };
    const preview = await w().previewLoggingPatch(cfg(), profileUuid, KEY, egress);
    expect(preview).toMatchObject({ egressChanged: true, egressCarried: true });
    expect(preview.egressRefused).toBeUndefined();
    const before = (await nodeRow())?.lastStatusChange;
    expect(
      await w().applyLoggingPatch(cfg(), profileUuid, preview.baseToken, KEY, { egress }),
    ).toEqual({ sent: true });
    await applied(before);
    expect(socks(await rawConfig()).settings).toEqual(socks(flat).settings);
    expect(await certNames('a.example')).toEqual(['a.example']);
    expect((await w().previewLoggingPatch(cfg(), profileUuid, KEY, egress)).egressChanged).toBe(
      false,
    );
  });

  test('gate 7: turning it off restores the target, members served before and after', async () => {
    startClient(vlessUuid, 'a.example');
    expect(await until(async () => ((await connects()) ? true : null), 60_000, 1500)).toBe(true);
    let tries = 0;
    let fails = 0;
    let polling = true;
    const poll = (async () => {
      while (polling) {
        tries++;
        if (!(await connects())) fails++;
        await sleep(500);
      }
    })();
    const { before } = await setRouter(null, true);
    await applied(before);
    const back = await until(async () => ((await connects()) ? true : null), 60_000, 1000);
    await sleep(3000);
    polling = false;
    await poll;
    // A profile write restarts the node's Xray: a short gap is every write's,
    // not the revert's. What matters is that members are served after it.
    observed.revertPoll = { tries, fails };
    expect(back).toBe(true);
    const c = await rawConfig();
    expect(c.inbounds.map((i: { tag: string }) => i.tag)).toEqual([TAG]);
    expect(c.inbounds[0].streamSettings.realitySettings.target).toBe(ORIGINAL);
    expect(c.outbounds.some((o: { tag: string }) => String(o.tag).startsWith('fcpsni-'))).toBe(
      false,
    );
    // Egress stayed where it was.
    expect(c.outbounds.some((o: { tag: string }) => o.tag === 'fcpwarp')).toBe(true);
    expect(await certNames('a.example')).toEqual(['cover.example']);
  });

  test('gate 6: a router port taken on the node fails the bind; the revert write brings it back', async () => {
    const port = ROUTER_PORT + 1;
    docker(
      'run',
      '-d',
      '--rm',
      '--name',
      'rw-test-router-blocker',
      '--network',
      'container:rw-test-node',
      '-v',
      `${process.cwd()}/docker/remnawave-node-test/tls-site.sh:/site.sh:ro`,
      '--entrypoint',
      'sh',
      'alpine/openssl',
      '/site.sh',
      String(port),
      'blocker.example',
    );
    await sleep(2000);
    const { before } = await setRouter(router({ port }), true);
    // What the backend says of the node once it tried (FCP's revert watches this).
    const row = await until(
      async () => {
        const n = await nodeRow();
        return n?.lastStatusChange !== before ? n : null;
      },
      120_000,
      1000,
    );
    await sleep(8000);
    const settled = await nodeRow();
    observed.bindFailure = {
      first: { isConnected: row?.isConnected, lastStatusMessage: row?.lastStatusMessage },
      settled: {
        isConnected: settled?.isConnected,
        xrayUptime: settled?.xrayUptime,
        lastStatusMessage: settled?.lastStatusMessage,
      },
    };
    const served = await connects();
    observed.bindFailureMemberServed = served;
    expect(served, 'a member was still served on a node whose router could not bind').toBe(false);
    // The revert write: target back, block out.
    const back = await setRouter(null, true);
    await applied(back.before);
    expect(await until(async () => ((await connects()) ? true : null), 90_000, 1500)).toBe(true);
    docker('rm', '-f', 'rw-test-router-blocker');
  });
});
