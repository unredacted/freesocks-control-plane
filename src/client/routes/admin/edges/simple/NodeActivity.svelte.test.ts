import { QueryClient } from '@tanstack/svelte-query';
import { flushSync, unmount } from 'svelte';
import { afterEach, describe, expect, test, vi } from 'vitest';
import type { TimelineEventDetail, TimelineResponse } from '../../../../../shared/contracts/edges';
import {
  relayListenersQuery,
  relayLookupQuery,
  relayTimelineQuery,
  timelineEventQuery,
} from '@client/lib/edgesApi';
import { mountWithQuery } from '../../../../testing/mountWithQuery';
import NodeActivity from './NodeActivity.svelte';

vi.mock('@client/lib/edgesApi', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@client/lib/edgesApi')>()),
  relayLookupQuery: vi.fn(),
  relayListenersQuery: vi.fn(),
  relayTimelineQuery: vi.fn(),
  timelineEventQuery: vi.fn(),
}));

const loaded = <T>(data: T) => ({
  isPending: false,
  isError: false,
  error: null,
  data,
  refetch: () => Promise.resolve(),
});

const at = (min: number) => new Date(Date.UTC(2026, 10, 30, 12, min)).toISOString();
const row = (id: string, action: string, min: number, payload: unknown = null) => ({
  id,
  actorType: 'system' as const,
  actorId: null,
  action,
  targetType: 'relay',
  targetId: 'r1',
  payload,
  requestId: null,
  createdAt: at(min),
  subject: 'relay' as const,
});

const ROTATED = row('a2', 'edge.rotated', 2, { rotationId: 'rot1', hostsFlipped: 1 });
const REQUESTED = {
  ...row('a1', 'edge.rotation_requested', 1),
  actorType: 'admin' as const,
  actorId: 'adm1',
  subject: 'rotation' as const,
};

const DETAILS: Record<string, TimelineEventDetail> = {
  a2: {
    entry: ROTATED,
    actor: { adminName: null, trigger: 'detector' },
    rotation: {
      id: 'rot1',
      kind: 'replace',
      trigger: 'detector',
      phase: 'done',
      terminal: true,
      outcome: null,
      reason: null,
      burn: true,
      hostsPlanned: 1,
      startedAt: at(1),
      finishedAt: at(2),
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
      {
        id: 'e2',
        role: 'to',
        name: 'address-two',
        addresses: { v4: '192.0.2.20', v6: null, hostname: null },
        layer: 'l4',
        status: 'active',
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
    related: [REQUESTED],
    relatedBy: 'rotation',
    relatedTruncated: false,
  },
  a1: {
    entry: REQUESTED,
    actor: { adminName: 'Op', trigger: 'manual' },
    rotation: null,
    edges: [],
    listener: null,
    related: [],
    relatedBy: null,
    relatedTruncated: false,
  },
};

let client: QueryClient;
let app: ReturnType<typeof mountWithQuery> | null = null;
const detailsHref = vi.fn(
  (p: { tab: string; edge?: string | null; rotation?: string | null; listener?: string | null }) =>
    `/node?tab=${p.tab}&edge=${p.edge ?? ''}&rotation=${p.rotation ?? ''}&listener=${p.listener ?? ''}`,
);

function mount() {
  vi.mocked(relayLookupQuery).mockReturnValue(loaded({ id: 'r1', slug: 'node-one' }) as never);
  vi.mocked(relayListenersQuery).mockReturnValue(loaded({ listeners: [] }) as never);
  const timeline: TimelineResponse = { entries: [ROTATED, REQUESTED], truncated: false };
  vi.mocked(relayTimelineQuery).mockReturnValue(loaded(timeline) as never);
  // Reads the open id on each access, as the real query re-keys on it.
  vi.mocked(timelineEventQuery).mockImplementation(
    (_ref, auditId) =>
      ({
        isPending: false,
        isError: false,
        error: null,
        get data() {
          const id = auditId();
          return id ? DETAILS[id] : undefined;
        },
        refetch: () => Promise.resolve(),
      }) as never,
  );
  client = new QueryClient();
  app = mountWithQuery(client, NodeActivity, { slug: 'node-one', heading: false, detailsHref });
  flushSync();
}
afterEach(() => {
  if (app) unmount(app);
  app = null;
  client.clear();
});

const buttonNamed = (text: RegExp) =>
  [...document.querySelectorAll('button')].find((b) => text.test(b.textContent ?? ''));
const dialog = () => document.querySelector('[role="dialog"]');
const linkNamed = (text: RegExp) =>
  [...(dialog()?.querySelectorAll('a') ?? [])].find((a) => text.test(a.textContent ?? ''));

describe('Activity details', () => {
  test('each event is a button that opens its details', async () => {
    mount();
    expect(dialog()).toBeNull();
    const open = [...document.querySelectorAll('ol[aria-label="Recent activity"] button')];
    expect(open).toHaveLength(2);
    expect(open[0]!.getAttribute('aria-expanded')).toBe('false');
    (open[0] as HTMLButtonElement).click();
    flushSync();
    await vi.waitFor(() => expect(dialog()).not.toBeNull());
    expect(open[0]!.getAttribute('aria-expanded')).toBe('true');
    const text = dialog()!.textContent ?? '';
    expect(text).toContain('Automatic replacement (the block detector)');
    expect(text).toContain('What it acted on');
    expect(text).toContain('Replaced address');
    expect(text).toContain('New address');
    expect(text).toContain('Other steps of this run');
    expect(text).not.toContain('—');
  });

  test('the details poll at the busy cadence while the origin is busy', () => {
    mount();
    const ref = vi.mocked(timelineEventQuery).mock.calls[0]![0];
    expect(typeof ref.rotating).toBe('function');
    expect(ref.rotating!()).toBe(false);
  });

  test('its address, run and transport link into the node details', async () => {
    mount();
    buttonNamed(/./)!.click();
    flushSync();
    await vi.waitFor(() => expect(dialog()).not.toBeNull());
    expect(linkNamed(/192\.0\.2\.10/)?.getAttribute('href')).toBe(
      '/node?tab=edges&edge=e1&rotation=&listener=',
    );
    expect(linkNamed(/192\.0\.2\.20/)?.getAttribute('href')).toContain('edge=e2');
    expect(linkNamed(/^Replace/)?.getAttribute('href')).toContain(
      'tab=rotations&edge=&rotation=rot1',
    );
    expect(linkNamed(/VLESS/)?.getAttribute('href')).toContain('tab=listeners');
    expect(linkNamed(/VLESS/)?.getAttribute('href')).toContain('listener=a');
  });

  test('a related step opens in the same sheet, with who asked for it', async () => {
    mount();
    buttonNamed(/./)!.click();
    flushSync();
    await vi.waitFor(() => expect(dialog()).not.toBeNull());
    const related = [...dialog()!.querySelectorAll('section button')];
    expect(related).toHaveLength(1);
    (related[0] as HTMLButtonElement).click();
    flushSync();
    await vi.waitFor(() => expect(dialog()!.textContent).toContain('An admin (Op)'));
    expect(dialog()!.textContent).not.toContain('Other steps of this run');
  });
});
