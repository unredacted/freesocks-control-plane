// @vitest-environment node
/**
 * The fallback check (sniRouterChecks.throughCheck): a name off the list,
 * through the node, must be answered as the default site itself answers it.
 * Fixture names are `*.example` only.
 */
import { describe, expect, test } from 'vitest';
import { throughCheck } from './sniRouterChecks';
import type { HandshakeResult } from './lib/edges/sni/family';

const c = {
  name: '*',
  host: '192.0.2.1',
  port: 443,
  defaultHost: 'cover.example',
  defaultPort: 443,
};
const dial = async () => ({ ok: true as const, host: '198.51.100.7', all: ['198.51.100.7'] });
/** `node` answers through the node, `site` from the default site directly. */
const inspectWith =
  (node: HandshakeResult, site: HandshakeResult) =>
  async (a: { host: string }): Promise<HandshakeResult> =>
    a.host === c.host ? node : site;
const cert = (names: string[]): HandshakeResult => ({
  ok: true,
  authorized: false,
  protocol: 'TLSv1.3',
  names,
});
const refused: HandshakeResult = { ok: false, error: 'refused' };

describe('fallback check', () => {
  test('passes when the node answers as the default site does', async () => {
    const same = cert(['cover.example', 'www.cover.example']);
    expect(await throughCheck(c, inspectWith(same, same) as never, dial)).toEqual({ ok: true });
    // A site that refuses names it does not serve refuses them through the node too.
    expect(await throughCheck(c, inspectWith(refused, refused) as never, dial)).toEqual({
      ok: true,
    });
  });

  test('fails when the node answers differently from the default site', async () => {
    const site = cert(['cover.example']);
    expect(
      await throughCheck(c, inspectWith(cert(['other.example']), site) as never, dial),
    ).toEqual({ ok: false, code: 'fallback_wrong_site' });
    expect(await throughCheck(c, inspectWith(refused, site) as never, dial)).toEqual({
      ok: false,
      code: 'fallback_refused',
    });
    expect(await throughCheck(c, inspectWith(site, refused) as never, dial)).toEqual({
      ok: false,
      code: 'fallback_wrong_site',
    });
  });

  test('a listed name passes only with a certificate valid for it', async () => {
    const named = { ...c, name: 'a.example' };
    const valid: HandshakeResult = { ok: true, authorized: true, protocol: 'TLSv1.3' };
    expect(await throughCheck(named, inspectWith(valid, valid) as never, dial)).toEqual({
      ok: true,
    });
    expect(
      await throughCheck(named, inspectWith({ ...valid, authorized: false }, valid) as never, dial),
    ).toEqual({ ok: false, code: 'q_cert' });
  });
});
