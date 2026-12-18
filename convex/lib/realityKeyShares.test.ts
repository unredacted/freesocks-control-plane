import { describe, expect, test } from 'vitest';
import YAML from 'yaml';
import { addressRemark } from './backend/hostRemark';
import { MIHOMO_YAML } from './backend/subscriptionTemplates/MIHOMO';
import { encodeBase64 } from './edges/render/base64';
import {
  askKaringKeyShare,
  askMlkemKeyShare,
  askMlkemKeyShareInLinks,
  isKaringUserAgent,
  KARING_KEY_SHARE_OPTION,
  MLKEM_KEY_SHARE_OPTION,
} from './realityKeyShares';
import { finishMemberBody } from './subscriptionDelivery';

const UUID = '11111111-2222-3333-4444-555555555555';
type Obj = Record<string, unknown>;

// The proxies the backend's Mihomo generator writes for a Host WITHOUT the
// Mihomo override (no `support-x25519mlkem768`). Example values only.
const REALITY: Obj = {
  name: 'reality',
  type: 'vless',
  server: '192.0.2.10',
  port: 443,
  uuid: UUID,
  'packet-encoding': 'xudp',
  flow: 'xtls-rprx-vision',
  tls: true,
  servername: 'www.decoy-a.example',
  'client-fingerprint': 'chrome',
  'reality-opts': { 'public-key': 'PUBKEY', 'short-id': '0123' },
};
const XHTTP: Obj = {
  name: 'xhttp',
  type: 'vless',
  server: '192.0.2.11',
  port: 443,
  uuid: UUID,
  tls: true,
  servername: 'www.decoy-b.example',
  network: 'xhttp',
  'client-fingerprint': 'chrome',
  'reality-opts': { 'public-key': 'PUBKEY', 'short-id': 'ab' },
  'xhttp-opts': {
    path: '/x',
    mode: 'stream-one',
    'download-settings': {
      server: '192.0.2.12',
      port: 443,
      tls: true,
      servername: 'www.decoy-c.example',
      'reality-opts': { 'public-key': 'PUBKEY2', 'short-id': 'cd' },
    },
  },
};
const WS_TLS: Obj = {
  name: 'ws',
  type: 'vless',
  server: 'cdn.example',
  port: 443,
  uuid: UUID,
  tls: true,
  servername: 'cdn.example',
  network: 'ws',
  'ws-opts': { path: '/ws', headers: { Host: 'cdn.example' } },
};

/** The backend's Mihomo template with these proxies spliced in, as it serves it. */
function body(proxies: Obj[]): string {
  const doc = YAML.parse(MIHOMO_YAML) as Obj & { 'proxy-groups': Obj[] };
  doc.proxies = proxies;
  doc['proxy-groups'][0]!.proxies = proxies.map((p) => p.name);
  return YAML.stringify(doc);
}

const asked = (opts: unknown) => ({ ...(opts as Obj), [MLKEM_KEY_SHARE_OPTION]: true });

describe('askMlkemKeyShare', () => {
  test('every REALITY proxy asks, the XHTTP download leg too, and nothing else moves', () => {
    const before = body([REALITY, XHTTP, WS_TLS]);
    const out = askMlkemKeyShare(before);
    expect(out.added).toBe(3);
    const doc = YAML.parse(out.content) as Obj & { proxies: Obj[] };
    const expected = YAML.parse(before) as Obj & { proxies: Obj[] };
    expected.proxies[0]!['reality-opts'] = asked(REALITY['reality-opts']);
    expected.proxies[1]!['reality-opts'] = asked(XHTTP['reality-opts']);
    const download = (expected.proxies[1]!['xhttp-opts'] as Obj)['download-settings'] as Obj;
    download['reality-opts'] = asked(download['reality-opts']);
    expect(doc).toEqual(expected);
    // A short id that reads like a number stays the string the node expects.
    expect((doc.proxies[0]!['reality-opts'] as Obj)['short-id']).toBe('0123');
  });

  test('a finished body comes back as it was', () => {
    const once = askMlkemKeyShare(body([REALITY, XHTTP])).content;
    expect(askMlkemKeyShare(once)).toEqual({ content: once, added: 0 });
  });

  test('a key the Host already sets stays, either way', () => {
    const off = {
      ...REALITY,
      'reality-opts': { 'public-key': 'P', [MLKEM_KEY_SHARE_OPTION]: false },
    };
    const on = { ...REALITY, name: 'on', 'reality-opts': asked({ 'public-key': 'P' }) };
    const both = body([off, on]);
    expect(askMlkemKeyShare(both)).toEqual({ content: both, added: 0 });
  });

  test('a body without a REALITY proxy, or not a Clash body, comes back verbatim', () => {
    const link = `vless://${UUID}@192.0.2.10:443?security=reality&type=tcp&sni=a.example&fp=chrome&pbk=P&sid=ab#x`;
    for (const content of [
      body([WS_TLS]),
      link,
      encodeBase64(link),
      JSON.stringify({ outbounds: [{ type: 'vless', tls: { reality: { enabled: true } } }] }),
      JSON.stringify([{ remarks: 'x', outbounds: [] }]),
      '<html>proxies:</html>',
      'proxies: [unclosed',
      'proxies: just a string',
      '',
    ])
      expect(askMlkemKeyShare(content)).toEqual({ content, added: 0 });
  });

  test('a proxy that is not an object, or REALITY options that are not, is skipped', () => {
    const odd = body([REALITY]).replace('proxies:\n', 'proxies:\n  - just-a-name\n');
    const out = askMlkemKeyShare(odd);
    expect(out.added).toBe(1);
    const strange = body([{ ...REALITY, 'reality-opts': 'PUBKEY' }]);
    expect(askMlkemKeyShare(strange)).toEqual({ content: strange, added: 0 });
  });
});

describe('finishMemberBody', () => {
  test('names the entries and asks for the key share, whatever the naming', () => {
    const NODE = 'quiet-amber-falcon';
    const named = { ...REALITY, name: addressRemark(NODE, 'www.decoy-a.example') };
    for (const naming of [{ siteName: 'FreeSocks', place: 'Example City' }, null]) {
      const doc = YAML.parse(finishMemberBody(body([named]), naming)) as { proxies: Obj[] };
      expect(doc.proxies[0]!['reality-opts']).toEqual(asked(REALITY['reality-opts']));
      if (naming) expect(doc.proxies[0]!.name).not.toContain(NODE);
    }
  });
});

// The sing-box JSON the backend writes for a REALITY Host and a WebSocket one.
// Example values only.
const SINGBOX = (reality: Obj = { enabled: true, public_key: 'PUBKEY', short_id: '0123' }) =>
  JSON.stringify({
    outbounds: [
      { type: 'selector', tag: 'proxy', outbounds: ['reality', 'ws'] },
      {
        type: 'vless',
        tag: 'reality',
        server: '192.0.2.10',
        server_port: 443,
        uuid: UUID,
        flow: 'xtls-rprx-vision',
        tls: {
          enabled: true,
          server_name: 'www.decoy-a.example',
          utls: { enabled: true, fingerprint: 'chrome' },
          reality,
        },
      },
      {
        type: 'vless',
        tag: 'ws',
        server: 'edge.example',
        server_port: 443,
        uuid: UUID,
        tls: { enabled: true, server_name: 'edge.example' },
        transport: { type: 'ws', path: '/ws' },
      },
      { type: 'direct', tag: 'direct' },
    ],
  });
const outbound = (content: string, tag: string) =>
  (JSON.parse(content) as { outbounds: Obj[] }).outbounds.find((o) => o.tag === tag)!;

describe('askKaringKeyShare (Karing sing-box fork)', () => {
  test('asks in every REALITY outbound, and only there', () => {
    const out = askKaringKeyShare(SINGBOX());
    expect(out.added).toBe(1);
    expect((outbound(out.content, 'reality').tls as Obj).reality).toEqual({
      enabled: true,
      public_key: 'PUBKEY',
      short_id: '0123',
      [KARING_KEY_SHARE_OPTION]: true,
    });
    expect(outbound(out.content, 'ws')).toEqual(outbound(SINGBOX(), 'ws'));
  });

  test('a key the entry already sets, true or false, stays; a disabled reality is left alone', () => {
    for (const reality of [
      { enabled: true, public_key: 'PUBKEY', [KARING_KEY_SHARE_OPTION]: false },
      { enabled: false, public_key: 'PUBKEY' },
    ]) {
      const body = SINGBOX(reality);
      expect(askKaringKeyShare(body)).toEqual({ content: body, added: 0 });
    }
  });

  test('is idempotent: a finished body comes back as it was', () => {
    const once = askKaringKeyShare(SINGBOX()).content;
    expect(askKaringKeyShare(once)).toEqual({ content: once, added: 0 });
  });

  test('any other body comes back verbatim', () => {
    for (const other of [
      body([REALITY]),
      encodeBase64('vless://x@192.0.2.10:443?security=reality#r'),
      '<html></html>',
      '{not json',
      '{"log":{}}',
    ])
      expect(askKaringKeyShare(other)).toEqual({ content: other, added: 0 });
  });

  test('only Karing User-Agents ask, through finishMemberBody', () => {
    expect(isKaringUserAgent('Karing/1.2.28.3100')).toBe(true);
    expect(isKaringUserAgent('SFA/1.14.9')).toBe(false);
    expect(isKaringUserAgent(null)).toBe(false);
    const karing = finishMemberBody(SINGBOX(), null, 'Karing/1.2.28.3100');
    expect((outbound(karing, 'reality').tls as Obj).reality).toHaveProperty(
      KARING_KEY_SHARE_OPTION,
      true,
    );
    // The official sing-box refuses a key it does not know: never in its body.
    for (const ua of ['SFA/1.14.9', 'SFI (sing-box 1.14.9; language en_US)', null])
      expect(finishMemberBody(SINGBOX(), null, ua)).toBe(SINGBOX());
  });
});

describe('askMlkemKeyShareInLinks (Mihomo link import)', () => {
  const reality = `vless://${UUID}@192.0.2.10:443?encryption=none&flow=xtls-rprx-vision&type=tcp&security=reality&sni=www.decoy-a.example&fp=chrome&pbk=PUBKEY&sid=0123#r`;
  const ws = `vless://${UUID}@edge.example:443?encryption=none&type=ws&security=tls&path=%2Fws#w`;
  const trojan = `trojan://secret@edge.example:443?security=tls&type=ws#t`;

  test('asks in a VLESS REALITY link, before its remark, and nowhere else', () => {
    const out = askMlkemKeyShareInLinks([reality, ws, trojan].join('\r\n'));
    expect(out.added).toBe(1);
    const [r, w, t] = out.content.split('\r\n');
    expect(r).toBe(reality.replace('#r', '&support-x25519mlkem768=true#r'));
    expect(new URL(r!).searchParams.get('support-x25519mlkem768')).toBe('true');
    expect([w, t]).toEqual([ws, trojan]);
  });

  test('keeps a base64 body base64, and is idempotent', () => {
    const once = askMlkemKeyShareInLinks(encodeBase64([reality, ws].join('\n')));
    expect(once.added).toBe(1);
    expect(once.content).not.toContain('vless://');
    expect(askMlkemKeyShareInLinks(once.content)).toEqual({ content: once.content, added: 0 });
  });

  test('a link that already says, true or false, stays; other bodies come back verbatim', () => {
    const said = reality.replace('#r', '&support-x25519mlkem768=false#r');
    for (const other of [said, ws, body([REALITY]), '{"outbounds":[]}', '<html></html>'])
      expect(askMlkemKeyShareInLinks(other)).toEqual({ content: other, added: 0 });
  });

  test('finishMemberBody asks in link bodies for every User-Agent', () => {
    for (const ua of [null, 'v2rayNG/1.10.0', 'clash-verge/v2.4.1'])
      expect(finishMemberBody(reality, null, ua)).toContain('&support-x25519mlkem768=true#');
  });
});
