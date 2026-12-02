import { describe, expect, test } from 'vitest';
import {
  oldFrontsLine,
  shownOnRows,
  techLine,
  transportGroups,
  type ModeFacts,
  type NodeTransport,
  type RowsInput,
} from './transportRows';

const host = (remark: string, over: Record<string, unknown> = {}) => ({
  addressUuid: `h-${remark}`,
  remark,
  address: `${remark}.example`,
  port: 443,
  sni: null,
  host: null,
  path: null,
  alpn: null,
  fingerprint: null,
  securityLayer: null,
  isDisabled: false,
  isHidden: false,
  tag: null,
  viewPosition: 0,
  configProfileUuid: 'p',
  transportUuid: 't',
  nodeUuids: [],
  operatorFront: false,
  fcpOwned: false,
  ...over,
});

const transport = (tag: string, over: Partial<NodeTransport> = {}): NodeTransport => ({
  tag,
  transportUuid: `u-${tag}`,
  protocol: 'vless',
  port: 443,
  listen: '::',
  network: 'raw',
  security: 'reality',
  serverNames: ['a.example'],
  realityTarget: 'a.example:443',
  tlsServerName: null,
  path: null,
  serviceName: null,
  realityPublicKey: null,
  realityPublicKeyMismatch: false,
  encrypted: false,
  addresses: [],
  modeGroups: [{ groupUuid: `g-${tag}`, name: tag }],
  twin: false,
  realityRefusal: null,
  ...over,
});

const MODES: ModeFacts[] = [
  {
    slug: 'freedom-ws',
    name: 'Freedom-WebSocket',
    shape: { transport: 'ws', fronting: 'edge-l7' },
    tag: 'FREEDOM_WEBSOCKET',
    twin: { tag: 'FREEDOM_WEBSOCKET_E' },
  },
  {
    slug: 'freedom-reality',
    name: 'Freedom-Reality',
    shape: { transport: 'reality', fronting: 'edge-l4' },
    tag: 'FREEDOM_REALITY',
    twin: null,
  },
  {
    slug: 'privacy-reality',
    name: 'Privacy-Reality',
    shape: { transport: 'reality', fronting: 'direct' },
    tag: 'PRIVACY_REALITY',
    twin: null,
  },
  {
    slug: 'privacy-hysteria',
    name: 'Privacy-Hysteria',
    shape: { transport: 'hysteria', fronting: 'direct' },
    tag: 'PRIVACY_HYSTERIA',
    twin: null,
  },
];

const intent = (slug: string, over: Partial<NonNullable<RowsInput['intent']>> = {}) => {
  const m = MODES.find((x) => x.slug === slug)!;
  return {
    mode: { slug, name: m.name, shape: m.shape },
    modeEnabled: true,
    stage: 'live',
    extraModes: [],
    twin: null,
    ...over,
  } as NonNullable<RowsInput['intent']>;
};

const input = (over: Partial<RowsInput>): RowsInput => ({
  node: {
    transports: [],
    frontKeys: null,
    profile: { profileUuid: 'p', name: 'P', transportCount: 1, changedAt: null },
  },
  intent: null,
  modes: MODES,
  fronted: false,
  canWrite: true,
  ...over,
});

const wsGroup = [{ groupUuid: 'g', name: 'Freedom-WebSocket' }];
const ws = transport('FREEDOM_WEBSOCKET', {
  network: 'ws',
  security: 'none',
  serverNames: null,
  realityTarget: null,
  listen: '127.0.0.1',
  port: 8443,
  path: '/ws',
  modeGroups: wsGroup,
  addresses: [host('tmpl', { fcpOwned: true }), host('old-lb', { operatorFront: true })],
});
const wsTwin = transport('FREEDOM_WEBSOCKET_E', {
  network: 'ws',
  security: 'none',
  serverNames: null,
  realityTarget: null,
  listen: '127.0.0.1',
  port: 8444,
  path: '/wse',
  encrypted: true,
  twin: true,
  modeGroups: wsGroup,
  addresses: [host('tmpl-e', { fcpOwned: true })],
});
const twinServing = {
  state: 'serving' as const,
  code: null,
  route: { path: '/wse', port: 8444 },
  routeBy: 'role' as const,
  routeServed: true,
  fronts: { checked: 3, published: 3 },
  since: '2026-11-17T00:00:00.000Z',
};

describe('a fronted WebSocket node with its encrypted twin', () => {
  const groups = transportGroups(
    input({
      node: { ...input({}).node, transports: [wsTwin, ws], frontKeys: { stale: 40, total: 2050 } },
      intent: intent('freedom-ws', { twin: twinServing } as never),
      fronted: true,
    }),
  );

  test('one group, its own mode, the plain transport before the twin', () => {
    expect(groups.map((g) => [g.name, g.role])).toEqual([
      ['Freedom-WebSocket', "this node's mode"],
    ]);
    expect(groups[0]!.rows.map((r) => [r.title, r.reach])).toEqual([
      ['Freedom-WebSocket', 'fronted'],
      ['Freedom-WebSocket, encrypted', 'twin'],
    ]);
  });

  test('the plain one: through the fronts, old fronts said short, no address on the row', () => {
    const r = groups[0]!.rows[0]!;
    expect([r.dot, r.sentence, r.toAddresses]).toEqual([
      'green',
      "Members get it through this node's fronts.",
      true,
    ]);
    expect(r.oldFronts).toBe(
      '1 old front is left out of subscriptions, but 40 of 2,050 keys have not fetched since go-live, so their apps still use it.',
    );
    expect(r.addAddress).toBe('details');
    expect(r.changePort).toBe(false);
    expect(r.tech).toBe("VLESS · WebSocket · path /ws · port 8443 on the node's front server");
  });

  test('the twin: its own status and Stop on the row, never an address by hand', () => {
    const r = groups[0]!.rows[1]!;
    expect(r.dot).toBe('green');
    expect(r.sentence).toContain('Serving. Members get it through 3 fronts.');
    expect([r.twin, r.addAddress]).toEqual([true, null]);
    expect(r.tech).toBe(
      "VLESS Encryption · WebSocket · path /wse · port 8444 on the node's front server",
    );
    expect(shownOnRows(groups)).toEqual({ twin: true, extraModes: [] });
  });

  test('a twin edited back to plain on the backend is never called encrypted', () => {
    const g = transportGroups(
      input({
        node: { ...input({}).node, transports: [{ ...wsTwin, encrypted: false }] },
        intent: intent('freedom-ws', { twin: twinServing } as never),
        fronted: true,
      }),
    );
    expect(g[0]!.rows[0]!.dot).toBe('amber');
    expect(g[0]!.rows[0]!.sentence).toContain('no longer encrypts');
    expect(g[0]!.rows[0]!.title).toBe('Freedom-WebSocket, twin, not encrypted');
    expect(g[0]!.rows[0]!.tech.startsWith('VLESS · ')).toBe(true);
    expect(g[0]!.rows[0]!.reach).toBe('twin');
  });

  test('staged until the node is live', () => {
    const g = transportGroups(
      input({
        node: { ...input({}).node, transports: [ws] },
        intent: intent('freedom-ws', { stage: 'gate' } as never),
        fronted: true,
      }),
    );
    expect([g[0]!.rows[0]!.dot, g[0]!.rows[0]!.sentence]).toEqual([
      'amber',
      "Members will get it through this node's fronts once the node is live.",
    ]);
  });
});

describe('a direct Privacy node that also serves Hysteria', () => {
  const reality = transport('PRIVACY_REALITY', {
    modeGroups: [{ groupUuid: 'g1', name: 'Privacy-Reality' }],
    addresses: [host('a'), host('b'), host('c', { isDisabled: true })],
  });
  const hysteria = transport('PRIVACY_HYSTERIA', {
    protocol: 'hysteria',
    network: 'hysteria',
    security: 'tls',
    serverNames: null,
    realityTarget: null,
    modeGroups: [{ groupUuid: 'g2', name: 'Privacy-Hysteria' }],
    addresses: [host('h')],
  });
  const extra = {
    slug: 'privacy-hysteria',
    state: 'serving' as const,
    code: null,
    firewall: {
      port: 443,
      protocol: 'udp' as const,
      confirmedBy: 'role' as const,
      confirmed: true,
    },
    checked: 'client' as const,
    since: '2026-11-23T00:00:00.000Z',
  };
  const base = input({
    node: { ...input({}).node, transports: [hysteria, reality] },
    intent: intent('privacy-reality', { extraModes: [extra] }),
  });

  test('its own mode first, then the mode it also serves', () => {
    const groups = transportGroups(base);
    expect(groups.map((g) => [g.name, g.role])).toEqual([
      ['Privacy-Reality', "this node's mode"],
      ['Privacy-Hysteria', 'also served by this node'],
    ]);
  });

  test('REALITY: the addresses members get (one turned off does not count), actions on the row', () => {
    const r = transportGroups(base)[0]!.rows[0]!;
    expect([r.reach, r.dot, r.sentence]).toEqual([
      'direct',
      'green',
      'Members get 2 addresses of this node.',
    ]);
    expect([r.addAddress, r.changePort, r.snis, r.frontNode]).toEqual(['row', true, true, false]);
    expect(r.tech).toBe('VLESS · TCP · REALITY · port 443');
  });

  test("Hysteria: the extra mode's status and Stop on its row, read as Hysteria 2", () => {
    const groups = transportGroups(base);
    const r = groups[1]!.rows[0]!;
    expect(r.sentence).toBe('Serving. A real client connected and verified the certificate pin.');
    expect(r.extraMode?.slug).toBe('privacy-hysteria');
    expect(r.addAddress).toBe('details');
    expect(r.tech).toBe('Hysteria 2 · QUIC (UDP) · port 443');
    expect(shownOnRows(groups)).toEqual({ twin: false, extraModes: ['privacy-hysteria'] });
  });

  test('without the backend setup, the extra mode is still found by its slug', () => {
    const groups = transportGroups({ ...base, modes: null });
    expect(groups.map((g) => g.name)).toEqual(['Privacy-Reality', 'Privacy-Hysteria']);
    expect(groups[1]!.rows[0]!.extraMode?.slug).toBe('privacy-hysteria');
  });

  test('every address turned off: nobody gets it', () => {
    const off = transport('PRIVACY_REALITY', {
      modeGroups: [{ groupUuid: 'g1', name: 'Privacy-Reality' }],
      addresses: [host('a', { isDisabled: true })],
    });
    const r = transportGroups(
      input({ node: { ...input({}).node, transports: [off] }, intent: intent('privacy-reality') }),
    )[0]!.rows[0]!;
    expect([r.dot, r.sentence, r.reach]).toEqual([
      'grey',
      'Its 1 address is turned off, so no member gets it.',
      'none',
    ]);
  });
});

describe('a node of a fronted mode that nothing fronts', () => {
  const t = transport('FREEDOM_REALITY', {
    modeGroups: [{ groupUuid: 'g', name: 'Freedom-Reality' }],
  });
  const at = (fronted: boolean | null) =>
    transportGroups(
      input({
        node: { ...input({}).node, transports: [t] },
        intent: intent('freedom-reality'),
        fronted,
      }),
    )[0]!.rows[0]!;

  test('not reached: Front this node on the row, an address by hand only in Details', () => {
    const r = at(false);
    expect([r.reach, r.dot, r.frontNode, r.addAddress]).toEqual(['none', 'amber', true, 'details']);
    expect(r.sentence).toContain('Its mode is fronted');
  });

  test('its addresses all turned off: not reached, and Front this node still offered', () => {
    const off = { ...t, addresses: [host('a', { isDisabled: true })] };
    const r = transportGroups(
      input({
        node: { ...input({}).node, transports: [off] },
        intent: intent('freedom-reality'),
        fronted: false,
      }),
    )[0]!.rows[0]!;
    expect([r.reach, r.frontNode, r.addAddress]).toEqual(['none', true, 'details']);
    expect(r.sentence).toContain('Its mode is fronted');
  });

  test('while whether anything fronts it is unknown, no Front this node', () => {
    const r = at(null);
    expect([r.frontNode, r.sentence]).toEqual([false, 'Members get no address for it yet.']);
  });
});

describe('the rest', () => {
  test('a mode members cannot pick is said on its group', () => {
    const g = transportGroups(
      input({
        node: { ...input({}).node, transports: [transport('PRIVACY_REALITY')] },
        intent: intent('privacy-reality', { modeEnabled: false }),
      }),
    );
    expect(g[0]!.warning).toBe(
      'Members cannot pick this mode right now, so this node reaches nobody.',
    );
  });

  test('a mode members cannot pick: no row of it says members get it', () => {
    const direct = transport('PRIVACY_REALITY', {
      modeGroups: [{ groupUuid: 'g1', name: 'Privacy-Reality' }],
      addresses: [host('a')],
    });
    const d = transportGroups(
      input({
        node: { ...input({}).node, transports: [direct] },
        intent: intent('privacy-reality', { modeEnabled: false }),
      }),
    )[0]!.rows[0]!;
    const w = transportGroups(
      input({
        node: { ...input({}).node, transports: [ws, wsTwin] },
        intent: intent('freedom-ws', { modeEnabled: false, twin: twinServing } as never),
        fronted: true,
      }),
    )[0]!.rows;
    for (const r of [d, ...w]) {
      expect(r.dot).toBe('amber');
      expect(r.sentence).toBe('Members cannot pick this mode right now, so nobody gets it.');
    }
    // How it is reached and its actions stay: the twin can still be stopped.
    expect([d.reach, w[0]!.reach, w[1]!.reach, w[1]!.twin]).toEqual([
      'direct',
      'fronted',
      'twin',
      true,
    ]);
  });

  test('a transport in no mode group goes last, and nobody gets it', () => {
    const g = transportGroups(
      input({
        node: {
          ...input({}).node,
          transports: [transport('STRAY', { modeGroups: [] }), transport('PRIVACY_REALITY')],
        },
        intent: intent('privacy-reality'),
      }),
    );
    expect(g.map((x) => x.name)).toEqual(['Privacy-Reality', 'In no mode group']);
    expect(g[1]!.rows[0]!.sentence).toBe('In no mode group, so no member gets it.');
  });

  test('a node no role enrolled groups by its mode groups, with no role words', () => {
    const g = transportGroups(
      input({
        node: {
          ...input({}).node,
          transports: [transport('OTHER', { modeGroups: [{ groupUuid: 'x', name: 'Squad-X' }] })],
        },
        modes: [],
      }),
    );
    expect(g.map((x) => [x.name, x.role])).toEqual([['Squad-X', null]]);
  });

  test('read-only: no actions', () => {
    const r = transportGroups(
      input({
        node: { ...input({}).node, transports: [transport('PRIVACY_REALITY')] },
        canWrite: false,
      }),
    )[0]!.rows[0]!;
    expect([r.addAddress, r.changePort]).toEqual([null, false]);
  });

  test('tech lines', () => {
    expect(
      techLine({
        protocol: 'vless',
        network: 'xhttp',
        security: 'reality',
        port: 443,
        listen: null,
        path: '/x',
        encrypted: false,
      }),
    ).toBe('VLESS · XHTTP · REALITY · path /x · port 443');
    expect(
      techLine({
        protocol: 'vless',
        network: 'ws',
        security: 'none',
        port: 80,
        listen: '0.0.0.0',
        path: null,
        encrypted: false,
      }),
    ).toBe('VLESS · WebSocket · no TLS · port 80');
    expect(
      techLine({
        protocol: 'vless',
        network: 'raw',
        security: 'reality',
        port: null,
        listen: null,
        path: null,
        encrypted: false,
      }),
    ).toBe('VLESS · TCP · REALITY · several ports');
  });

  test('old fronts: several, every key fetched', () => {
    expect(oldFrontsLine(2, { stale: 0, total: 9 })).toBe(
      '2 old fronts are left out of subscriptions. Delete them when their traffic stops.',
    );
  });
});
