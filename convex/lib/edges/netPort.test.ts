/**
 * The network port: what a V8 action installs so the edge adapters' lookups
 * run in convex/netOps.ts (Node). An answer and a resolver code must cross the
 * action boundary intact, and a lookup with no port installed must fail loudly.
 */
import { afterEach, describe, expect, test } from 'vitest';
import type { ActionCtx } from '../../_generated/server';
import { NetLookupError, net, netCaaLookup, setNetPort } from './net';
import { useNetPort } from './netPort';

afterEach(() => setNetPort(null));

function ctxAnswering(answer: (args: Record<string, unknown>) => unknown) {
  const calls: Array<Record<string, unknown>> = [];
  const ctx = {
    runAction: async (_fn: unknown, args: Record<string, unknown>) => {
      calls.push(args);
      return answer(args);
    },
  } as unknown as ActionCtx;
  return { ctx, calls };
}

describe('network port', () => {
  test('a lookup with no port installed fails loudly', async () => {
    expect(() => net()).toThrow(/network port not installed/);
    await expect(netCaaLookup('example.org')).rejects.toThrow(/network port not installed/);
  });

  test('answers come back as values', async () => {
    const { ctx, calls } = ctxAnswering((a) =>
      'zone' in a ? { ok: true, value: ['ns1.example.net'] } : { ok: true, value: [] },
    );
    useNetPort(ctx);
    await expect(net().ns('example.org')).resolves.toEqual(['ns1.example.net']);
    await expect(netCaaLookup('example.org')).resolves.toEqual([]);
    expect(calls).toEqual([{ zone: 'example.org' }, { name: 'example.org' }]);
  });

  test('a resolver code crosses intact, so callers can tell "no record" from a failure', async () => {
    const { ctx } = ctxAnswering(() => ({ ok: false, code: 'ENODATA' }));
    useNetPort(ctx);
    const err = await net()
      .resolveAtCloudflare('CNAME', 'app.example.org')
      .catch((e) => e);
    expect(err).toBeInstanceOf(NetLookupError);
    expect(err.code).toBe('ENODATA');
  });

  test('the TLS check answers a state', async () => {
    const { ctx, calls } = ctxAnswering(() => 'ready');
    useNetPort(ctx);
    await expect(
      net().tlsServing({ address: '192.0.2.1', hostname: 'a.example.org', timeoutMs: 1000 }),
    ).resolves.toBe('ready');
    expect(calls[0]).toEqual({ address: '192.0.2.1', hostname: 'a.example.org', timeoutMs: 1000 });
  });
});
