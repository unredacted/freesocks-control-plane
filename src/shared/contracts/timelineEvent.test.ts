/**
 * The Activity details contract (`GET relays/{id}/timeline/{auditId}`): what
 * the server sends parses, and what it must not send is refused. The server
 * half is convex/edgeOperator.test.ts, which reads the endpoint through this
 * same schema.
 */
import { describe, expect, test } from 'vitest';
import { TimelineEntry, TimelineEventDetail, TimelineResponse } from './edges';

const ENTRY = {
  id: 'a1',
  actorType: 'system',
  actorId: null,
  action: 'edge.rotated',
  targetType: 'relay',
  targetId: 'r1',
  payload: { rotationId: 'rot1', hostsFlipped: 1 },
  requestId: null,
  createdAt: '2026-11-30T12:00:00.000Z',
  subject: 'relay',
} as const;

const DETAIL = {
  entry: ENTRY,
  actor: { adminName: null, trigger: 'detector' },
  rotation: {
    id: 'rot1',
    kind: 'replace',
    trigger: 'detector',
    phase: 'done',
    terminal: true,
    outcome: null,
    reason: null,
    burn: false,
    hostsPlanned: 1,
    startedAt: '2026-11-30T11:59:00.000Z',
    finishedAt: '2026-11-30T12:00:00.000Z',
  },
  edges: [
    {
      id: 'e1',
      role: 'from',
      name: 'address-one',
      addresses: { v4: '192.0.2.10', v6: null, hostname: null },
      layer: 'l4',
      status: 'destroyed',
      provider: null,
    },
  ],
  listener: {
    id: 'l1',
    listenerKey: 'a',
    protocol: 'vless',
    streamTransport: 'raw',
    security: 'reality',
    originPort: 443,
    retired: false,
  },
  related: [{ ...ENTRY, id: 'a0', action: 'edge.rotation_requested', subject: 'rotation' }],
  relatedBy: 'rotation',
  relatedTruncated: false,
};

describe('TimelineEventDetail', () => {
  test('a run row with its addresses, transport and related rows parses', () => {
    const d = TimelineEventDetail.parse(DETAIL);
    expect(d.rotation?.trigger).toBe('detector');
    expect(d.edges[0]!.role).toBe('from');
    expect(d.related[0]!.subject).toBe('rotation');
  });

  test('a plain row: no run, no transport, no related rows', () => {
    const d = TimelineEventDetail.parse({
      ...DETAIL,
      actor: { adminName: 'Op', trigger: null },
      rotation: null,
      edges: [],
      listener: null,
      related: [],
      relatedBy: null,
    });
    expect(d.actor.adminName).toBe('Op');
  });

  test('refuses an unknown address role, trigger or subject', () => {
    expect(
      TimelineEventDetail.safeParse({ ...DETAIL, edges: [{ ...DETAIL.edges[0], role: 'old' }] })
        .success,
    ).toBe(false);
    expect(
      TimelineEventDetail.safeParse({ ...DETAIL, actor: { adminName: null, trigger: 'cron' } })
        .success,
    ).toBe(false);
    expect(TimelineEntry.safeParse({ ...ENTRY, subject: 'node' }).success).toBe(false);
  });

  test('the list contract still reads the same rows', () => {
    const r = TimelineResponse.parse({ entries: [ENTRY] });
    expect(r.truncated).toBe(false);
    expect(r.entries[0]).toEqual(ENTRY);
  });
});
