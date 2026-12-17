import { afterEach, describe, expect, test, vi } from 'vitest';
import { jsonRes, mockFetch } from '../testing/mockFetch';
import {
  agentTokenName,
  localtonetDescription,
  localtonetProvider,
  localtonetPublicV4,
} from './localtonet';
import { EDGE_PROVIDER_CAPABILITIES } from './capabilities';
import { isAgentWaitCode } from '../../../../src/shared/contracts/edgeCodes';
import type { EdgeSpec, Ledger, LocaltonetConfig } from './types';

const TOKEN = 'SECRETAGENTTOKEN0123456789abcdefg';
const cfg: LocaltonetConfig = {
  type: 'localtonet',
  apiKey: 'SECRET_KEY',
  serverCode: 'DE',
  agentToken: { name: 'fcp-agent-o2', token: TOKEN },
};
const spec: EdgeSpec = {
  name: 'fcp-relay-o2-cafebabe',
  listeners: [{ edgePort: 443, members: [{ address: '198.51.100.7', port: 8443 }] }],
};
const tpl = localtonetProvider.templateSchema.parse({});
const LIVE = {
  id: 1,
  status: 1,
  connectionStatus: true,
  serverIp: '203.0.113.70',
  serverPort: 30443,
  isReserved: true,
};

afterEach(() => vi.unstubAllGlobals());

describe('localtonet: what one look at the tunnel says', () => {
  test('active only when started, its agent connected, its port given and kept, at a public IPv4', () => {
    expect(localtonetDescription(LIVE, true)).toEqual({
      state: 'active',
      addresses: { v4: '203.0.113.70' },
      health: 'unknown',
      edgePort: 30443,
    });
  });

  test.each([
    [{ ...LIVE, connectionStatus: false }, 'agent_not_connected'],
    [{ ...LIVE, connectionStatus: null }, 'agent_not_connected'],
    [{ ...LIVE, serverPort: null }, 'port_not_assigned'],
    [{ ...LIVE, isReserved: false }, 'port_not_reserved'],
    [{ ...LIVE, serverIp: '10.0.0.1', url: 'de.localto.net:30443' }, 'address_unknown'],
  ])('waits, never publishable: %o -> %s', (t, code) => {
    const d = localtonetDescription(t, true);
    expect(d).toMatchObject({ state: 'pending', code, addresses: {} });
    expect(d.edgePort).toBeUndefined();
  });

  test('the agent codes are the ones the rotation keeps as a wait', () => {
    for (const code of ['agent_not_connected', 'port_not_assigned', 'port_not_reserved'])
      expect(isAgentWaitCode(code)).toBe(true);
    expect(isAgentWaitCode('address_unknown')).toBe(false);
  });

  test('a stopped tunnel waits before its start step, and is an error after it', () => {
    expect(localtonetDescription({ ...LIVE, status: 0 }, false)).toMatchObject({
      state: 'pending',
      code: 'tunnel_not_started',
    });
    expect(localtonetDescription({ ...LIVE, status: 'Passive' }, true)).toMatchObject({
      state: 'error',
      code: 'tunnel_stopped',
    });
    expect(localtonetDescription({ ...LIVE, status: 'Active' }, true).state).toBe('active');
  });

  test('the address is the server IPv4, else a literal in the url', () => {
    expect(localtonetPublicV4({ id: 1, serverIp: null, url: '203.0.113.9:30443' })).toBe(
      '203.0.113.9',
    );
    expect(localtonetPublicV4({ id: 1, serverIp: '2001:db8::1', url: 'de.localto.net:1' })).toBe(
      undefined,
    );
  });

  test('a disconnected agent on a live tunnel reads offline', () => {
    expect(localtonetDescription({ ...LIVE, connectionStatus: false }, true).health).toBe(
      'offline',
    );
  });
});

describe('localtonet: the origin token', () => {
  test('named after the origin part of the edge name, with a suffix of its own', () => {
    expect(agentTokenName('fcp-relay-o2-cafebabe', 'abc123')).toBe('fcp-agent-o2-abc123');
    expect(agentTokenName('fcp-relay-node-a-b-0badf00d', '00ff00')).toBe(
      'fcp-agent-node-a-b-00ff00',
    );
  });

  test('a token FCP holds that LocalToNet no longer lists is made again', async () => {
    const stub = mockFetch((c) =>
      c.method === 'POST' ? jsonRes('NEWAGENTTOKEN0123456789abcdefghij', 201) : jsonRes([]),
    );
    const [step] = localtonetProvider.planProvision(cfg, spec, tpl);
    const out = await localtonetProvider.runStep(cfg, step!, spec, tpl, {
      steps: [],
      resources: [],
    });
    expect(out).toMatchObject({
      status: 'done',
      agentToken: {
        name: expect.stringMatching(/^fcp-agent-o2-[0-9a-f]{6}$/),
        token: 'NEWAGENTTOKEN0123456789abcdefghij',
      },
    });
    expect(stub.calls.map((c) => c.method)).toEqual(['GET', 'POST']);
    const made = (out as { agentToken: { name: string } }).agentToken.name;
    expect(made).not.toBe(cfg.agentToken!.name);
    expect(stub.calls[1]!.body).toEqual({ customName: made });
  });

  test('a lost token create is made again (its value came only in the lost answer)', async () => {
    const [step] = localtonetProvider.planProvision(cfg, spec, tpl);
    const { agentToken: _a, ...none } = cfg;
    const ledger: Ledger = { steps: [], resources: [] };
    const stub = mockFetch(() => jsonRes([{ id: 7, name: 'fcp-agent-o2' }]));
    expect((await localtonetProvider.discover(none, step!, spec, ledger, 1)).status).toBe(
      'confirmed_absent',
    );
    expect(stub.calls).toHaveLength(0);
    expect((await localtonetProvider.discover(cfg, step!, spec, ledger, 1)).status).toBe('found');
  });

  test('discovery never takes a kept token LocalToNet no longer lists', async () => {
    // The kept token was deleted at LocalToNet and its replacement's answer was
    // lost: only the replacement (its own name) is listed, so the step is absent
    // and made again, never "found" on the stale token.
    mockFetch(() => jsonRes([{ id: 8, name: 'fcp-agent-o2-1a2b3c' }]));
    const [step] = localtonetProvider.planProvision(cfg, spec, tpl);
    const out = await localtonetProvider.discover(
      cfg,
      step!,
      spec,
      { steps: [], resources: [] },
      1,
    );
    expect(out.status).toBe('confirmed_absent');
  });

  test('no tunnel is made without the token', async () => {
    const { agentToken: _a, ...none } = cfg;
    const [, tunnel] = localtonetProvider.planProvision(none, spec, tpl);
    await expect(
      localtonetProvider.runStep(none, tunnel!, spec, tpl, { steps: [], resources: [] }),
    ).rejects.toThrow(/no agent token/);
  });
});

describe('localtonet: the tunnel', () => {
  const ledger: Ledger = {
    steps: [],
    resources: [
      {
        stepId: 'tunnel',
        kind: 'lb',
        resourceId: '1',
        ownership: 'created',
        deleteState: 'present',
      },
    ],
  };

  test('the start step names, starts, and keeps the port, a refused keep is not fatal', async () => {
    const stub = mockFetch((c) =>
      c.path.endsWith('/port-reserved')
        ? jsonRes({ title: 'Start the tunnel first' }, 400)
        : new Response(null, { status: 204 }),
    );
    const [, , start] = localtonetProvider.planProvision(cfg, spec, tpl);
    expect(await localtonetProvider.runStep(cfg, start!, spec, tpl, ledger)).toEqual({
      status: 'done',
      resources: [],
    });
    expect(stub.calls.map((c) => `${c.method} ${c.path}${c.query}`)).toEqual([
      'PATCH /api/v2/tunnels/1/title',
      'POST /api/v2/tunnels/1/actions/start',
      'PATCH /api/v2/tunnels/1/port-reserved?isReserve=true',
    ]);
    expect(stub.calls[0]!.body).toEqual({ title: spec.name });
  });

  test('describe keeps a port the start step could not, then reads the tunnel again', async () => {
    let reserved = false;
    const stub = mockFetch((c) => {
      if (c.path.endsWith('/port-reserved')) {
        reserved = true;
        return new Response(null, { status: 204 });
      }
      return jsonRes({ ...LIVE, isReserved: reserved });
    });
    const started: Ledger = {
      ...ledger,
      steps: [{ id: 'start', kind: 'start_tunnel', state: 'done' } as never],
    };
    expect(await localtonetProvider.describe(cfg, started)).toMatchObject({
      state: 'active',
      edgePort: 30443,
    });
    expect(stub.calls.map((c) => `${c.method} ${c.path}${c.query}`)).toEqual([
      'GET /api/v2/tunnels/1',
      'PATCH /api/v2/tunnels/1/port-reserved?isReserve=true',
      'GET /api/v2/tunnels/1',
    ]);
  });

  test('a keep still refused leaves the edge waiting on its port, asked again next time', async () => {
    const stub = mockFetch((c) =>
      c.path.endsWith('/port-reserved')
        ? jsonRes({ title: 'Not yet' }, 400)
        : jsonRes({ ...LIVE, isReserved: false }),
    );
    const started: Ledger = {
      ...ledger,
      steps: [{ id: 'start', kind: 'start_tunnel', state: 'done' } as never],
    };
    expect(await localtonetProvider.describe(cfg, started)).toMatchObject({
      state: 'pending',
      code: 'port_not_reserved',
    });
    await localtonetProvider.describe(cfg, started);
    expect(stub.calls.filter((c) => c.path.endsWith('/port-reserved'))).toHaveLength(2);
  });

  test('the tunnel dials the listener port on the node, and its target is kept for the command', async () => {
    mockFetch(() => jsonRes({ ...LIVE, id: 9, clientIp: '127.0.0.1', clientPort: 8443 }, 201));
    const [, tunnel] = localtonetProvider.planProvision(cfg, spec, tpl);
    const out = await localtonetProvider.runStep(cfg, tunnel!, spec, tpl, {
      steps: [],
      resources: [],
    });
    expect(out).toEqual({
      status: 'done',
      resources: [
        {
          kind: 'lb',
          resourceId: '9',
          ownership: 'created',
          meta: { localIp: '127.0.0.1', localPort: 8443, serverCode: 'DE' },
        },
      ],
    });
  });

  test('destroy deletes the tunnel only; a 404 confirms it is gone', async () => {
    const stub = mockFetch((c, i) =>
      i === 0 ? new Response(null, { status: 204 }) : jsonRes({ title: 'Not Found' }, 404),
    );
    const [r] = localtonetProvider.planDestroy(cfg, ledger);
    expect(await localtonetProvider.runDestroy(cfg, r!, ledger)).toEqual({
      status: 'delete_requested',
    });
    expect(await localtonetProvider.runDestroy(cfg, r!, ledger)).toEqual({
      status: 'confirmed_gone',
    });
    expect(stub.calls.every((c) => c.method === 'DELETE' && c.path === '/api/v2/tunnels/1')).toBe(
      true,
    );
  });

  test('a tunnel that is gone at LocalToNet describes as gone', async () => {
    mockFetch(() => jsonRes({ title: 'Not Found' }, 404));
    expect((await localtonetProvider.describe(cfg, ledger)).state).toBe('gone');
  });
});

describe('localtonet: capability', () => {
  test('a node agent serves its edges; TCP only; the wait fits inside a rotation', () => {
    const caps = EDGE_PROVIDER_CAPABILITIES.localtonet;
    expect(caps.nodeAgent).toBe(true);
    expect(caps.udp).toBe(false);
    expect(caps.layer).toBe('l4');
    // Three typical builds is the provision timeout: no longer than the 2 h wall clock.
    expect(3 * caps.typicalProvisionMs).toBeLessThanOrEqual(120 * 60_000);
  });
});
