import { QueryClient } from '@tanstack/svelte-query';
import { flushSync, unmount } from 'svelte';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import { ApiCallError } from '@client/lib/api';
import { sniKeys, turnRouterOff, turnRouterOn } from '@client/lib/sniApi';
import type { SniRouterStatus } from '../../../../../shared/contracts/sni';
import { mountWithQuery } from '../../../../testing/mountWithQuery';
import RouterPanel from './RouterPanel.svelte';
import { ROUTER_ACTION_WORDS as W } from './lib/routerWords';

vi.mock('@client/lib/sniApi', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@client/lib/sniApi')>()),
  invalidateSni: vi.fn(),
  turnRouterOn: vi.fn(),
  turnRouterOff: vi.fn(),
}));

let client: QueryClient;
let app: ReturnType<typeof mountWithQuery> | null = null;

function show(s: Partial<SniRouterStatus>) {
  client.setQueryData(sniKeys.router('b-1'), { enabled: true, state: 'off', nodes: [], ...s });
  app = mountWithQuery(client, RouterPanel, { bindingId: 'b-1' });
  flushSync();
}
const text = () => document.body.textContent ?? '';
const buttons = (name: string) =>
  [...document.querySelectorAll('button')].filter((b) => b.textContent?.trim() === name);

beforeEach(() => {
  client = new QueryClient({
    defaultOptions: { queries: { retry: false, staleTime: Infinity, refetchInterval: false } },
  });
  vi.mocked(turnRouterOn).mockResolvedValue({});
  vi.mocked(turnRouterOff).mockResolvedValue({});
});
afterEach(() => {
  if (app) unmount(app);
  app = null;
  client.clear();
  vi.mocked(turnRouterOn).mockReset();
  vi.mocked(turnRouterOff).mockReset();
});

describe("a port's router", () => {
  test('off: turned on after a warning', async () => {
    show({});
    expect(text()).toContain('Router off.');
    buttons(W.on)[0]!.click();
    flushSync();
    expect(text()).toContain('Try it first on a profile with one node.');
    buttons(W.on).at(-1)!.click();
    await vi.waitFor(() => expect(turnRouterOn).toHaveBeenCalledWith('b-1', false));
  });

  test('a node that cannot report the port asks for an acknowledgement', async () => {
    vi.mocked(turnRouterOn)
      .mockRejectedValueOnce(
        new ApiCallError(409, {
          error: { code: 'edge.sni.router_unverified_nodes', message: 'x' },
        }),
      )
      .mockResolvedValueOnce({});
    show({});
    buttons(W.on)[0]!.click();
    flushSync();
    buttons(W.on).at(-1)!.click();
    await vi.waitFor(() => expect(text()).toContain(W.ackTitle));
    buttons(W.ackConfirm)[0]!.click();
    await vi.waitFor(() => expect(turnRouterOn).toHaveBeenLastCalledWith('b-1', true));
  });

  test('the switch off: no way to turn it on, and where to switch it', () => {
    show({ enabled: false });
    expect(buttons(W.on)[0]!.disabled).toBe(true);
    expect(text()).toContain('Turn them on under SNIs, Settings.');
  });

  test('active: each node, and turned off after a warning', async () => {
    show({
      state: 'active',
      port: 10400,
      nodes: [
        {
          relaySlug: 'node-a',
          listenerKey: 'k',
          proven: 3,
          through: 3,
          failing: 0,
          retired: 0,
          fallback: 'ok',
        },
      ],
    });
    expect(text()).toContain('Router on, port 10400.');
    expect(text()).toContain('3 SNIs proven. SNIs off the list reach the default site.');
    buttons(W.off)[0]!.click();
    flushSync();
    buttons(W.off).at(-1)!.click();
    await vi.waitFor(() => expect(turnRouterOff).toHaveBeenCalledWith('b-1'));
  });
});
