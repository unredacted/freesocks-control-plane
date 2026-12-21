/**
 * Where an entry connects, in every shape a body carries it: share links the
 * codec parses, and the ones it does not (a vmess JSON blob, a legacy ss
 * credential, an ssr blob, a trojan link without a port), sing-box outbounds
 * and endpoints, Clash proxies.
 */
import { describe, expect, test } from 'vitest';
import {
  clashIsEntry,
  clashProxyAddresses,
  linkLineAddress,
  singboxEntryAddresses,
  singboxIsEntry,
} from './addresses';
import { encodeBase64 } from './base64';

const b64url = (s: string) =>
  encodeBase64(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

describe('linkLineAddress', () => {
  test('a link the codec parses', () => {
    expect(linkLineAddress('vless://u@192.0.2.10:443?security=reality#a')).toEqual({
      address: '192.0.2.10',
      port: 443,
    });
    expect(linkLineAddress('hy2://p@[2001:db8::10]:8443/?sni=x#b')).toEqual({
      address: '2001:db8::10',
      port: 8443,
    });
  });

  test('vmess: the v2rayN JSON blob (either alphabet) and the Shadowrocket form', () => {
    const json = JSON.stringify({ v: '2', ps: 'n', add: '192.0.2.10', port: '443', id: 'x' });
    expect(linkLineAddress(`vmess://${encodeBase64(json)}`)).toEqual({
      address: '192.0.2.10',
      port: 443,
    });
    expect(linkLineAddress(`vmess://${b64url(json)}#tag`)).toEqual({
      address: '192.0.2.10',
      port: 443,
    });
    expect(
      linkLineAddress(`vmess://${encodeBase64('auto:uuid@node.example:8080')}?remarks=x`),
    ).toEqual({ address: 'node.example', port: 8080 });
    // A blob that says nowhere, or is not base64 at all.
    expect(linkLineAddress(`vmess://${encodeBase64(JSON.stringify({ port: 1 }))}`)).toBeNull();
    expect(linkLineAddress('vmess://eyJhZGQiOiIi')).toBeNull();
    expect(linkLineAddress('vmess://!!not-base64!!')).toBeNull();
  });

  test('ss: SIP002, the legacy whole-credential form, and a base64 userinfo with a slash', () => {
    expect(linkLineAddress('ss://Y2hhY2hhMjA6cA@192.0.2.10:8388#k')).toEqual({
      address: '192.0.2.10',
      port: 8388,
    });
    expect(linkLineAddress(`ss://${encodeBase64('aes-128-gcm:p@ss@192.0.2.10:8388')}#k`)).toEqual({
      address: '192.0.2.10',
      port: 8388,
    });
    expect(linkLineAddress(`ss://${encodeBase64('aes-128-gcm:p@[2001:db8::10]:8388')}`)).toEqual({
      address: '2001:db8::10',
      port: 8388,
    });
    expect(linkLineAddress('ss://YWVz/x@192.0.2.10:8388#k')).toEqual({
      address: '192.0.2.10',
      port: 8388,
    });
    expect(linkLineAddress(`ss://${encodeBase64('no-address-here')}`)).toBeNull();
  });

  test('ssr, and a trojan link without a port', () => {
    const ssr = `192.0.2.10:8388:origin:aes-256-cfb:plain:${b64url('pw')}/?remarks=${b64url('r')}`;
    expect(linkLineAddress(`ssr://${b64url(ssr)}`)).toEqual({ address: '192.0.2.10', port: 8388 });
    expect(linkLineAddress('trojan://pw@192.0.2.10?security=tls&sni=x#t')).toEqual({
      address: '192.0.2.10',
      port: 0,
    });
    expect(linkLineAddress('trojan://pw@node.example/?sni=x')).toEqual({
      address: 'node.example',
      port: 0,
    });
  });

  test('not a share link, or no host that can be dialled', () => {
    expect(linkLineAddress('# a comment')).toBeNull();
    expect(linkLineAddress('STATUS=ok')).toBeNull();
    expect(linkLineAddress('wireguard://abcdefghijklmnop')).toBeNull();
    expect(linkLineAddress('trojan://pw@?sni=x')).toBeNull();
  });
});

describe('sing-box and Clash entries', () => {
  test('a sing-box outbound: server, a direct override, legacy WireGuard peers', () => {
    expect(singboxEntryAddresses({ type: 'vless', server: 'a.example', server_port: 1 })).toEqual([
      { address: 'a.example', port: 1 },
    ]);
    expect(
      singboxEntryAddresses({ type: 'direct', override_address: '192.0.2.10', override_port: 2 }),
    ).toEqual([{ address: '192.0.2.10', port: 2 }]);
    expect(
      singboxEntryAddresses({
        type: 'wireguard',
        peers: [{ server: '192.0.2.10', server_port: 3 }],
      }),
    ).toEqual([{ address: '192.0.2.10', port: 3 }]);
    expect(singboxEntryAddresses({ type: 'http', tag: 'h' })).toEqual([]);
  });

  test('a sing-box endpoint names its peer address `address`', () => {
    expect(
      singboxEntryAddresses({
        type: 'wireguard',
        address: ['10.0.0.2/32'],
        peers: [{ address: '192.0.2.10', port: 51820 }],
      }),
    ).toEqual([{ address: '192.0.2.10', port: 51820 }]);
    expect(singboxEntryAddresses({ type: 'tailscale', tag: 'ts' })).toEqual([]);
  });

  test('which sing-box outbounds are entries', () => {
    expect(singboxIsEntry({ type: 'vless' })).toBe(true);
    expect(singboxIsEntry({ type: 'direct' })).toBe(false);
    expect(singboxIsEntry({ type: 'selector', outbounds: [] })).toBe(false);
  });

  test('a Clash proxy: server, and a WireGuard peer server', () => {
    expect(clashProxyAddresses({ type: 'vless', server: 'a.example', port: 1 })).toEqual([
      { address: 'a.example', port: 1 },
    ]);
    expect(
      clashProxyAddresses({ type: 'wireguard', peers: [{ server: '192.0.2.10', port: 51820 }] }),
    ).toEqual([{ address: '192.0.2.10', port: 51820 }]);
    expect(clashIsEntry({ type: 'socks5' })).toBe(true);
    expect(clashIsEntry({ type: 'direct' })).toBe(false);
    expect(clashIsEntry({ type: 'REJECT' })).toBe(false);
  });
});
