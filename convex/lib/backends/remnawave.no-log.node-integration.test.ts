// @vitest-environment node
/**
 * NODE-SIDE CONTRACT, the no-log posture: what a real node RUNS when its
 * profile carries FCP's no-log block. The node software sets some fields of its
 * core's config itself, so this reads the config the node runs, not the profile.
 * `statsUserOnline` (the core's list of online addresses) stays off only in a
 * container without NET_ADMIN: the node role adds no capability, and neither
 * does docker-compose.remnawave-node-test.yml. Keep the two the same.
 *
 * Also what running without NET_ADMIN costs (docs/backends.md "A node without
 * NET_ADMIN"): the backend still counts online users; a disabled key is refused
 * on a new connection, and a connection it already had stays open.
 *
 * Run via `bun run test:integration:remnawave-node`. Never prints a node's
 * config: only the fields under test leave the container.
 */
import { execFileSync } from 'node:child_process';
import { generateKeyPairSync, randomUUID } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { connect, type Socket } from 'node:net';
import { afterAll, describe, expect, test } from 'vitest';
import { hardenXrayLoggingConfig } from './remnawave';

const BASE_URL = process.env.REMNAWAVE_TEST_URL;
const API_TOKEN = process.env.REMNAWAVE_TEST_TOKEN;
const ENABLED = process.env.REMNAWAVE_TEST_NODE === '1' && !!BASE_URL && !!API_TOKEN;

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

async function api(method: string, path: string, body?: unknown): Promise<any> {
  const res = await fetch(new URL(`/api/${path}`, BASE_URL), {
    method,
    headers: { authorization: `Bearer ${API_TOKEN}`, 'content-type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
    signal: AbortSignal.timeout(60_000),
  });
  if (!res.ok) throw new Error(`backend ${method} ${path.split('/')[0]}: HTTP ${res.status}`);
  const text = await res.text();
  const json = text.trim() ? JSON.parse(text) : undefined;
  return json && 'response' in json ? json.response : json;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
async function until<T>(
  read: () => Promise<T | null | false>,
  ms: number,
  every = 1000,
): Promise<T | null> {
  const end = Date.now() + ms;
  for (;;) {
    const v = await read().catch(() => null);
    if (v) return v;
    if (Date.now() > end) return null;
    await sleep(every);
  }
}

const keys = generateKeyPairSync('x25519');
const der = (k: Buffer) => k.subarray(-32).toString('base64url');
const PRIVATE_KEY = der(keys.privateKey.export({ type: 'pkcs8', format: 'der' }));
const PUBLIC_KEY = der(keys.publicKey.export({ type: 'spki', format: 'der' }));
const SHORT_ID = '0123456789abcdef';
const SNI = 'n0000.example';
const TAG = `fcp-nolog-${randomUUID().slice(0, 8)}`;
const PORT = 18100;

/** What the node's core RUNS: its log block and each policy level's online flag, nothing else. */
function nodePosture(): { log: Record<string, unknown>; online: Record<string, unknown> } {
  const raw = docker('exec', 'rw-test-node', 'cli', '--dump-config-raw');
  const config = JSON.parse(raw);
  const levels = Object.entries<any>(config.policy?.levels ?? {});
  return {
    log: config.log,
    online: Object.fromEntries(levels.map(([level, p]) => [level, p.statsUserOnline])),
  };
}

function startClient(vlessUuid: string) {
  writeFileSync(
    '.cache/remnawave-node-test/client.json',
    JSON.stringify({
      log: { loglevel: 'none' },
      inbounds: [
        {
          listen: '0.0.0.0',
          port: PORT,
          protocol: 'dokodemo-door',
          settings: { address: 'rw-test-origin', port: 80, network: 'tcp' },
        },
      ],
      outbounds: [
        {
          protocol: 'vless',
          settings: {
            address: 'rw-test-node',
            port: 443,
            id: vlessUuid,
            encryption: 'none',
            flow: 'xtls-rprx-vision',
          },
          streamSettings: {
            network: 'tcp',
            security: 'reality',
            realitySettings: {
              serverName: SNI,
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

/** One page over a NEW connection (a new session at the node). */
async function connects(): Promise<boolean> {
  try {
    const res = await fetch(`http://127.0.0.1:${PORT}/`, {
      headers: { connection: 'close' },
      signal: AbortSignal.timeout(8000),
    });
    return (await res.text()).includes('through-the-tunnel');
  } catch {
    return false;
  }
}

/** One member connection held open: every `page()` goes over the same session. */
class HeldConnection {
  private buf = '';
  private open = true;
  private constructor(private readonly socket: Socket) {
    socket.setEncoding('utf8');
    socket.on('data', (d) => (this.buf += d));
    socket.on('error', () => (this.open = false));
    socket.on('close', () => (this.open = false));
  }
  static async start(): Promise<HeldConnection> {
    const socket = connect(PORT, '127.0.0.1');
    await new Promise<void>((ok, fail) => {
      socket.once('connect', () => ok());
      socket.once('error', fail);
    });
    return new HeldConnection(socket);
  }
  async page(): Promise<boolean> {
    if (!this.open) return false;
    this.buf = '';
    this.socket.write('GET / HTTP/1.1\r\nHost: rw-test-origin\r\n\r\n');
    const end = Date.now() + 8000;
    while (this.open && Date.now() < end) {
      if (this.buf.includes('through-the-tunnel')) return true;
      await sleep(50);
    }
    return false;
  }
  end() {
    this.socket.destroy();
  }
}

describe.skipIf(!ENABLED)('remnawave node, the no-log posture (integration)', () => {
  const undo: string[] = [];
  const observed: Record<string, unknown> = {};
  let nodeUuid = '';
  let user: { id: string; vlessUuid: string };

  afterAll(async () => {
    console.info(`[no-log] observed ${JSON.stringify(observed)}`);
    for (const path of undo.reverse()) await api('DELETE', path).catch(() => {});
  });

  test('the core runs with logging off and no online-address list', async () => {
    const { config, changed } = hardenXrayLoggingConfig({
      inbounds: [
        {
          tag: TAG,
          port: 443,
          protocol: 'vless',
          settings: { clients: [], decryption: 'none' },
          streamSettings: {
            network: 'tcp',
            security: 'reality',
            realitySettings: {
              target: 'rw-test-origin:8443',
              serverNames: [SNI],
              privateKey: PRIVATE_KEY,
              shortIds: [SHORT_ID],
            },
          },
        },
      ],
      outbounds: [{ protocol: 'freedom', tag: 'DIRECT' }],
    });
    expect(changed).toBe(true);
    const profile = await api('POST', 'config-profiles', { name: TAG, config });
    undo.push(`config-profiles/${profile.uuid}`);
    const inbound = profile.inbounds[0].uuid;
    const squad = await api('POST', 'internal-squads', { name: TAG, inbounds: [inbound] });
    undo.push(`internal-squads/${squad.uuid}`);
    const u = await api('POST', 'users', {
      username: `fcp_nolog_${Date.now()}`,
      expireAt: '2099-01-01T00:00:00.000Z',
      trafficLimitBytes: 0,
      trafficLimitStrategy: 'NO_RESET',
      activeInternalSquads: [squad.uuid],
    });
    user = { id: u.uuid ?? String(u.id), vlessUuid: u.vlessUuid };
    undo.push(`users/${user.id}`);
    const node = await api('POST', 'nodes', {
      name: TAG,
      address: 'rw-test-node',
      port: 2222,
      configProfile: { activeConfigProfileUuid: profile.uuid, activeInbounds: [inbound] },
    });
    nodeUuid = node.uuid;
    undo.push(`nodes/${nodeUuid}`);
    const up = await until(
      async () => (await api('GET', `nodes/${nodeUuid}`)).isConnected,
      120_000,
      2000,
    );
    expect(up, 'the node never connected to the backend').toBe(true);

    const posture = nodePosture();
    observed.online = posture.online;
    expect(posture.log).toMatchObject({ access: 'none', error: 'none', dnsLog: false });
    expect(posture.online).toEqual({ '0': false });
  });

  test('the backend still counts who is online', async () => {
    startClient(user.vlessUuid);
    expect(await until(connects, 60_000, 1500), 'the member never connected').toBe(true);
    const online = await until(
      async () => {
        await connects();
        return (await api('GET', `nodes/${nodeUuid}`)).usersOnline || null;
      },
      120_000,
      2000,
    );
    observed.usersOnline = online;
    expect(online).toBe(1);
  });

  test('a disabled key is refused on a new connection; one it had open stays open', async () => {
    const held = await HeldConnection.start();
    try {
      expect(await held.page()).toBe(true);
      await api('POST', `users/${user.id}/actions/disable`);
      const refused = await until(async () => !(await connects()), 60_000, 1000);
      expect(refused, 'the disabled key still opens new connections').toBe(true);
      // Longer than the node takes to act on the removal.
      await sleep(10_000);
      observed.openConnectionServedAfterDisable = await held.page();
      expect(observed.openConnectionServedAfterDisable).toBe(true);
    } finally {
      held.end();
    }
  });
});
