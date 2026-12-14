import { describe, expect, test } from 'vitest';
import { NodeIntentView, NodeView } from '../../../../../shared/contracts/servers';
import { AttentionItem, type OriginStatus } from '../../../../../shared/contracts/edges';
import { transportGroups } from './transportRows';
import { checkAge } from './nodeOverview';
import { serviceStatus } from './nodeService';
import { cellOf, checkTodo } from './waysWords';

const evidence = { origin: null, checks: [], warnings: false, incomplete: false };
const node = NodeView.parse({
  nodeUuid: 'n',
  name: 'example',
  address: null,
  port: 443,
  countryCode: null,
  usersOnline: 3,
  online: true,
  isDisabled: false,
  tags: [],
  profile: { profileUuid: 'p', name: 'Test', transportCount: 1, changedAt: null },
  transports: [
    {
      tag: 'test',
      transportUuid: 't',
      protocol: 'vless',
      port: 443,
      listen: null,
      network: 'raw',
      security: 'tls',
      serverNames: null,
      realityTarget: null,
      tlsServerName: null,
      path: null,
      serviceName: null,
      realityPublicKey: null,
      realityPublicKeyMismatch: false,
      addresses: [],
      modeGroups: [],
    },
  ],
});
const intent = NodeIntentView.parse({
  id: 'i',
  name: node.name,
  mode: { slug: 'example', name: 'Example', shape: { transport: 'reality', fronting: 'direct' } },
  state: 'ready',
  code: null,
  stage: 'awaiting_approval',
  disposition: 'staged',
  machineRevision: 1,
  appliedRevision: 1,
  nodeUuid: node.nodeUuid,
  addressUuids: [],
  adopted: false,
  origin: { hostname: null, dns: 'none' },
  maintenance: false,
  run: null,
  retirement: null,
  registeredAt: '',
  updatedAt: '',
});
describe('service status', () => {
  test('a planned restart does not appear as an outage', () => {
    const offline = { ...node, online: false };
    expect(serviceStatus(evidence, offline, null, true).label).toBe('Restarting');
    expect(serviceStatus(evidence, offline).label).toBe('Unreachable');
    expect(serviceStatus(evidence, offline, { ...intent, stage: 'machine_applied' })).toMatchObject(
      { label: 'Never reached', verdict: expect.stringContaining('443') },
    );
    expect(serviceStatus(evidence, { ...offline, isDisabled: true }, null, true)).toMatchObject({
      label: 'Disabled',
      next: 'remove',
    });
  });
  test('maintenance, approval and retirement take priority over a positive backend reading', () => {
    expect(serviceStatus(evidence, node, intent)).toMatchObject({
      label: 'Review needed',
      next: 'overview',
    });
    expect(serviceStatus(evidence, node, { ...intent, maintenance: true }).label).toBe(
      'Maintenance',
    );
    const retiring = NodeIntentView.parse({
      ...intent,
      retirement: { stage: 'needs_admin', code: null },
    });
    expect(serviceStatus(evidence, node, retiring).label).toBe('Retirement requested');
  });
  test('missing observations and missing configuration never imply healthy service', () => {
    expect(serviceStatus({ ...evidence, incomplete: true }, node).label).toBe('Partial status');
    expect(serviceStatus(evidence).label).toBe('Partial status');
    expect(serviceStatus(evidence, { ...node, profile: null }).label).toBe('No config profile');
    expect(serviceStatus(evidence, { ...node, transports: [] }).next).toBe('transports');
  });
  test('a country failure and an app failure have distinct explanations', () => {
    const row = {
      tag: 'test',
      name: 'Example',
      where: '',
      app: cellOf(['ok']),
      countries: { CA: cellOf(['bad']) },
      networks: {},
      addresses: [],
      todo: checkTodo({ app: null, blockedIn: ['CA'], someIn: [], fronted: false, auto: false }),
    };
    expect(serviceStatus({ ...evidence, checks: [row] }, node)).toMatchObject({
      label: 'Degraded',
      next: 'checks',
      verdict: expect.stringContaining('networks'),
    });
    expect(
      serviceStatus({ ...evidence, checks: [{ ...row, app: cellOf(['bad']) }] }, node).verdict,
    ).toContain('app check');
  });
});

describe('member availability', () => {
  const groups = transportGroups({ node, intent: null, modes: [], fronted: false, canWrite: true });
  test('a positive backend reading cannot override missing groups', () => {
    const status = serviceStatus({ ...evidence, groups, backend: 'one', canWrite: true }, node);
    expect(status).toMatchObject({ label: 'No group assigned', repair: 'groups' });
    expect(status.verdict).toContain('on one');
    expect(serviceStatus({ ...evidence, groups }, node).verdict).toContain('administrator');
    expect(serviceStatus({ ...evidence, groups }, node, intent).label).toBe('Review needed');
    expect(serviceStatus({ ...evidence, groups }, { ...node, online: false }).label).toBe(
      'Unreachable',
    );
  });
  test('published addresses alone cannot establish subscription delivery', () => {
    const origin = { delivery: { kind: 'dark', code: 'render_disabled' }, published: 2 } as const;
    const status = serviceStatus({ ...evidence, groups, origin: origin as never }, node);
    expect(status).toMatchObject({ label: 'New configurations unavailable', repair: 'rendering' });
    expect(status.verdict).toContain('last configuration');
  });
  test('compatibility acknowledgment only applies to the matching warning, never an outage or missing data', () => {
    const kind = 'reality_refuses_clients';
    const item = AttentionItem.parse({
      id: 'a',
      relayId: 'r',
      relaySlug: 'node',
      severity: 'warning',
      kind,
      action: 'open_relay',
      facts: { count: 1, refuses: ['singbox'] },
      since: null,
    });
    const origin: OriginStatus = {
      kind: 'needs-you',
      dot: 'amber',
      code: kind,
      runId: null,
      runKind: null,
      step: null,
      published: 2,
      standbys: 0,
      offline: 0,
      worstHealth: 'online',
      layers: ['l4'],
      attention: true,
      delivery: { kind: 'serving', code: null },
      failedRunId: null,
      fronted: true,
    };
    const current = { ...evidence, origin, edgeItems: [item], warnings: true };
    expect(serviceStatus(current, node).alert).toBe(item);
    expect(serviceStatus({ ...current, edgeItems: [] }, node).alert).toBeUndefined();
    expect(serviceStatus({ ...current, incomplete: true }, node).label).toBe('Partial status');
    expect(serviceStatus({ ...current, origin: { ...origin, offline: 1 } }, node)).toMatchObject({
      kind: 'bad',
      verdict: '1 address is offline.',
      next: 'ways',
    });
    expect(
      serviceStatus({ ...current, origin: { ...origin, code: 'rotation_failed' } }, node).next,
    ).toBe('activity');
    expect(serviceStatus(current, { ...node, online: false }).label).toBe('Unreachable');
  });
  test('a failed app check still counts when there is no transport history', () => {
    const live = NodeIntentView.parse({
      ...intent,
      stage: 'live',
      disposition: 'live',
      modeEnabled: true,
      appCheck: { state: 'failed', at: '2026-01-01T11:00Z', code: null },
    });
    expect(serviceStatus(evidence, node, live)).toMatchObject({
      label: 'Degraded',
      next: 'checks',
    });
  });
  test('the latest non-empty bucket bounds check age', () => {
    const now = Date.parse('2026-01-01T12:10Z');
    expect(checkAge('2026-01-01T11:00Z', ['ok', 'none', 'none'], now)).toBe('40–70 min ago');
    expect(checkAge('2026-01-01T11:00Z', ['none', 'none', 'bad'], now)).toBe('Within 30 min');
    expect(checkAge('2026-01-01T11:00Z', ['none'], now)).toBeNull();
    expect(checkAge(undefined, ['ok'], now)).toBeNull();
  });
});
