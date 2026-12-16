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
  test('one per origin, named after the origin part of the edge name', () => {
    expect(agentTokenName('fcp-relay-o2-cafebabe')).toBe('fcp-agent-o2');
    expect(agentTokenName('fcp-relay-node-a-b-0badf00d')).toBe('fcp-agent-node-a-b');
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
      agentToken: { name: 'fcp-agent-o2', token: 'NEWAGENTTOKEN0123456789abcdefghij' },
    });
    expect(stub.calls.map((c) => c.method)).toEqual(['GET', 'POST']);
    expect(stub.calls[1]!.body).toEqual({ customName: 'fcp-agent-o2' });
  });

  test('a lost token create is made again (its value came only in the lost answer)', async () => {
    const [step] = localtonetProvider.planProvision(cfg, spec, tpl);
    const { agentToken: _a, ...none } = cfg;
    const ledger: Ledger = { steps: [], resources: [] };
    expect((await localtonetProvider.discover(none, step!, spec, ledger, 1)).status).toBe(
      'confirmed_absent',
    );
    expect((await localtonetProvider.discover(cfg, step!, spec, ledger, 1)).status).toBe('found');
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
