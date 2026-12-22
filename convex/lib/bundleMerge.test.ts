/**
 * The merge of a bundle key's slices (lib/bundleMerge.ts) for the formats with
 * groups: Mihomo / Clash YAML and sing-box JSON. Each slice is what one node's
 * render hands out (its entries, its own auto group, a selector); the merge
 * keeps every entry once, renames what repeats, and adds the top group.
 * Fixtures use RFC 5737 addresses and `*.example` names only.
 */
import YAML from 'yaml';
import { describe, expect, test } from 'vitest';
import { AUTO_GROUP_NAME } from '../../src/shared/entryNames';
import { mergeBundleBodies, nameSlices } from './bundleMerge';
import { decodeBase64Loose, encodeBase64 } from './edges/render/base64';
import { entryNamesOf, relabelMemberEntries } from './memberEntryNames';

type Obj = Record<string, unknown>;

function clashSlice(names: string[], server: string, auto: 'url-test' | 'fallback' | null) {
  return YAML.stringify({
    'mixed-port': 7890,
    proxies: names.map((name) => ({ name, type: 'vless', server, port: 443, uuid: 'u' })),
    'proxy-groups': [
      ...(auto
        ? [
            {
              name: AUTO_GROUP_NAME,
              type: auto,
              proxies: names,
              url: 'https://t.example',
              interval: 300,
              lazy: true,
            },
          ]
        : []),
      { name: 'Proxy', type: 'select', proxies: [...(auto ? [AUTO_GROUP_NAME] : []), ...names] },
    ],
    rules: ['MATCH,Proxy'],
  });
}

function singboxSlice(tags: string[], server: string, auto = true) {
  return JSON.stringify({
    log: { disabled: true },
    outbounds: [
      {
        type: 'selector',
        tag: 'proxy',
        outbounds: [...(auto ? [AUTO_GROUP_NAME] : []), ...tags],
        ...(auto ? { default: AUTO_GROUP_NAME } : {}),
      },
      ...(auto
        ? [
            {
              type: 'urltest',
              tag: AUTO_GROUP_NAME,
              outbounds: tags,
              url: 'https://t.example',
              interval: '3m',
              tolerance: 50,
            },
          ]
        : []),
      ...tags.map((tag) => ({ type: 'vless', tag, server, server_port: 443, uuid: 'u' })),
      { type: 'direct', tag: 'direct' },
    ],
    route: { final: 'proxy' },
  });
}

describe('mergeBundleBodies: Mihomo / Clash', () => {
  test('one fallback over each mode group, in slice order; entries once; selector folded', () => {
    const out = mergeBundleBodies([
      {
        mode: 'freedom-ws',
        content: clashSlice(['via CDN 1', 'via CDN 2'], '192.0.2.1', 'url-test'),
      },
      { mode: 'freedom-reality', content: clashSlice(['via Somewhere'], '192.0.2.2', 'url-test') },
    ]);
    expect(out.merged).toBe(true);
    const doc = YAML.parse(out.content) as Obj;
    expect((doc.proxies as Obj[]).map((p) => p.name)).toEqual([
      'via CDN 1',
      'via CDN 2',
      'via Somewhere',
    ]);
    const groups = doc['proxy-groups'] as Obj[];
    expect(groups.map((g) => [g.name, g.type])).toEqual([
      [AUTO_GROUP_NAME, 'fallback'],
      ['⚡ WebSocket', 'url-test'],
      ['⚡ REALITY', 'url-test'],
      ['Proxy', 'select'],
    ]);
    expect(groups[0]).toMatchObject({
      proxies: ['⚡ WebSocket', '⚡ REALITY'],
      lazy: true,
      // Checked where and as often as the modes' own groups.
      url: 'https://t.example',
      interval: 300,
    });
    expect(groups[1]!.proxies).toEqual(['via CDN 1', 'via CDN 2']);
    expect(groups[2]!.proxies).toEqual(['via Somewhere']);
    expect(groups[3]!.proxies).toEqual([
      AUTO_GROUP_NAME,
      '⚡ WebSocket',
      '⚡ REALITY',
      'via CDN 1',
      'via CDN 2',
      'via Somewhere',
    ]);
    // The frame is the first slice's: its rules and settings.
    expect(doc.rules).toEqual(['MATCH,Proxy']);
    expect(doc['mixed-port']).toBe(7890);
  });

  test('a repeated name is told apart by the mode, in its group too; names stay unique', () => {
    const out = mergeBundleBodies([
      { mode: 'freedom-reality', content: clashSlice(['via Somewhere'], '192.0.2.2', 'url-test') },
      { mode: 'freedom-xhttp', content: clashSlice(['via Somewhere'], '192.0.2.3', 'url-test') },
    ]);
    const doc = YAML.parse(out.content) as Obj;
    const names = (doc.proxies as Obj[]).map((p) => p.name);
    expect(names).toEqual(['via Somewhere', 'via Somewhere · XHTTP']);
    const groups = doc['proxy-groups'] as Obj[];
    expect(groups.find((g) => g.name === '⚡ XHTTP')!.proxies).toEqual(['via Somewhere · XHTTP']);
    const all = [...names, ...groups.map((g) => g.name)];
    expect(new Set(all).size).toBe(all.length);
  });

  test('a twin fallback group stays a fallback; a slice with no auto group joins with its entries', () => {
    const out = mergeBundleBodies([
      { mode: 'freedom-ws', content: clashSlice(['via CDN 1'], '192.0.2.1', 'fallback') },
      { mode: 'freedom-reality', content: clashSlice(['via Somewhere'], '192.0.2.2', null) },
    ]);
    const groups = (YAML.parse(out.content) as Obj)['proxy-groups'] as Obj[];
    expect(groups[0]).toMatchObject({
      type: 'fallback',
      proxies: ['⚡ WebSocket', 'via Somewhere'],
    });
    expect(groups[1]).toMatchObject({ name: '⚡ WebSocket', type: 'fallback' });
  });

  test('no slice has an auto group: entries merged, no group added', () => {
    const out = mergeBundleBodies([
      { mode: 'freedom-ws', content: clashSlice(['via CDN 1'], '192.0.2.1', null) },
      { mode: 'freedom-reality', content: clashSlice(['via Somewhere'], '192.0.2.2', null) },
    ]);
    const groups = (YAML.parse(out.content) as Obj)['proxy-groups'] as Obj[];
    expect(groups).toEqual([
      { name: 'Proxy', type: 'select', proxies: ['via CDN 1', 'via Somewhere'] },
    ]);
  });

  test('a slice that is not YAML of proxies: not merged, the first slice alone', () => {
    const first = clashSlice(['via CDN 1'], '192.0.2.1', 'url-test');
    expect(
      mergeBundleBodies([
        { mode: 'freedom-ws', content: first },
        { mode: 'freedom-reality', content: 'not: [valid' },
      ]),
    ).toEqual({ content: first, merged: false });
  });
});

describe('mergeBundleBodies: sing-box', () => {
  test('a flat urltest over every entry on top, each mode its own urltest, selector folded', () => {
    const out = mergeBundleBodies([
      { mode: 'freedom-ws', content: singboxSlice(['via CDN 1', 'via CDN 2'], '192.0.2.1') },
      { mode: 'freedom-reality', content: singboxSlice(['via Somewhere'], '192.0.2.2') },
    ]);
    expect(out.merged).toBe(true);
    const cfg = JSON.parse(out.content) as Obj;
    const obs = cfg.outbounds as Obj[];
    expect(obs.map((o) => o.tag)).toEqual([
      'proxy',
      AUTO_GROUP_NAME,
      '⚡ WebSocket',
      '⚡ REALITY',
      'via CDN 1',
      'via CDN 2',
      'via Somewhere',
      'direct',
    ]);
    const byTag = new Map(obs.map((o) => [o.tag, o]));
    expect(byTag.get(AUTO_GROUP_NAME)).toMatchObject({
      type: 'urltest',
      outbounds: ['via CDN 1', 'via CDN 2', 'via Somewhere'],
      tolerance: 50,
    });
    expect(byTag.get('⚡ REALITY')).toMatchObject({
      type: 'urltest',
      outbounds: ['via Somewhere'],
    });
    expect(byTag.get('proxy')).toMatchObject({
      default: AUTO_GROUP_NAME,
      outbounds: [
        AUTO_GROUP_NAME,
        '⚡ WebSocket',
        '⚡ REALITY',
        'via CDN 1',
        'via CDN 2',
        'via Somewhere',
      ],
    });
    expect(cfg.route).toEqual({ final: 'proxy' });
    // Only the first slice's frame: one `direct`, one selector.
    expect(obs.filter((o) => o.type === 'direct')).toHaveLength(1);
    expect(obs.filter((o) => o.type === 'selector')).toHaveLength(1);
  });

  test('a repeated tag is renamed with the mode; every tag unique', () => {
    const out = mergeBundleBodies([
      { mode: 'freedom-ws', content: singboxSlice(['via Somewhere'], '192.0.2.1') },
      { mode: 'freedom-reality', content: singboxSlice(['via Somewhere'], '192.0.2.2') },
    ]);
    const obs = (JSON.parse(out.content) as Obj).outbounds as Obj[];
    const tags = obs.map((o) => o.tag);
    expect(new Set(tags).size).toBe(tags.length);
    const renamed = obs.find((o) => o.tag === 'via Somewhere · REALITY')!;
    expect(renamed.server).toBe('192.0.2.2');
    expect(obs.find((o) => o.tag === '⚡ REALITY')!.outbounds).toEqual(['via Somewhere · REALITY']);
  });

  test('no auto group anywhere: the entries only', () => {
    const out = mergeBundleBodies([
      { mode: 'freedom-ws', content: singboxSlice(['via CDN 1'], '192.0.2.1', false) },
      { mode: 'freedom-reality', content: singboxSlice(['via Somewhere'], '192.0.2.2', false) },
    ]);
    const obs = (JSON.parse(out.content) as Obj).outbounds as Obj[];
    expect(obs.map((o) => o.tag)).toEqual(['proxy', 'via CDN 1', 'via Somewhere', 'direct']);
    expect(obs[0]!.outbounds).toEqual(['via CDN 1', 'via Somewhere']);
  });

  test('a slice that is not sing-box JSON: not merged', () => {
    const first = singboxSlice(['via CDN 1'], '192.0.2.1');
    expect(
      mergeBundleBodies([
        { mode: 'freedom-ws', content: first },
        { mode: 'freedom-reality', content: '{"nope":1}' },
      ]).merged,
    ).toBe(false);
  });
});

describe('nameSlices', () => {
  const naming = { siteName: 'FreeSocks', place: 'Example City', country: 'CA' };
  const link = (name: string, sni = 'a.example') =>
    `vless://u@192.0.2.1:443?security=reality&sni=${sni}#${encodeURIComponent(name)}`;
  const linkNames = (body: string) => entryNamesOf(body).entries;

  test('links: member names first, then the method; no node name is left, encoded or not', () => {
    for (const wrap of [(x: string) => x, encodeBase64]) {
      const { slices, method } = nameSlices(
        [
          {
            mode: 'freedom-ws',
            content: wrap([link('via CDN 1 · Encrypted'), link('via CDN 1')].join('\n')),
          },
          { mode: 'freedom-reality', content: wrap(link('secret-node | a.example')) },
          { mode: 'freedom-xhttp', content: wrap(link('other-node | a.example')) },
        ],
        naming,
      );
      expect(method).toBe('WebSocket');
      const { content } = mergeBundleBodies(slices);
      expect(linkNames(content)).toEqual([
        'via CDN 1 · WebSocket · Encrypted',
        'via CDN 1 · WebSocket',
        '🇨🇦 Example City · Direct · REALITY',
        '🇨🇦 Example City · Direct · XHTTP',
      ]);
      expect(decodeBase64Loose(content) ?? content).not.toMatch(/secret-node|other-node/);
      // The final relabel (run again on a cached body) changes nothing.
      expect(relabelMemberEntries(content, naming)).toEqual({ content, renamed: 0 });
    }
  });

  test('Mihomo: proxies, groups and rules follow the new names; group names stay', () => {
    const named = nameSlices(
      [
        { mode: 'freedom-ws', content: clashSlice(['via CDN 1'], '192.0.2.1', 'url-test') },
        { mode: 'freedom-xhttp', content: clashSlice(['via CDN 1'], '192.0.2.2', 'url-test') },
      ],
      naming,
    );
    const doc = YAML.parse(mergeBundleBodies(named.slices).content) as Obj;
    expect((doc.proxies as Obj[]).map((p) => p.name)).toEqual([
      'via CDN 1 · WebSocket',
      'via CDN 1 · XHTTP',
    ]);
    const groups = doc['proxy-groups'] as Obj[];
    expect(groups.map((g) => [g.name, g.proxies])).toEqual([
      [AUTO_GROUP_NAME, ['⚡ WebSocket', '⚡ XHTTP']],
      ['⚡ WebSocket', ['via CDN 1 · WebSocket']],
      ['⚡ XHTTP', ['via CDN 1 · XHTTP']],
      [
        'Proxy',
        [AUTO_GROUP_NAME, '⚡ WebSocket', '⚡ XHTTP', 'via CDN 1 · WebSocket', 'via CDN 1 · XHTTP'],
      ],
    ]);
    expect(doc.rules).toEqual(['MATCH,Proxy']);
  });

  test('sing-box: tags and every reference; routing outbounds and groups stay', () => {
    const named = nameSlices(
      [
        { mode: 'freedom-ws', content: singboxSlice(['via CDN 1'], '192.0.2.1') },
        { mode: 'freedom-reality', content: singboxSlice(['via Town'], '192.0.2.2') },
      ],
      naming,
    );
    const cfg = JSON.parse(mergeBundleBodies(named.slices).content) as { outbounds: Obj[] };
    const tags = cfg.outbounds.map((o) => o.tag);
    expect(tags).toContain('via CDN 1 · WebSocket');
    expect(tags).toContain('via Town · REALITY');
    expect(tags).toContain('direct');
    for (const o of cfg.outbounds)
      for (const m of (o.outbounds as string[] | undefined) ?? []) expect(tags).toContain(m);
    expect(cfg.outbounds.find((o) => o.tag === AUTO_GROUP_NAME)!.outbounds).toEqual([
      'via CDN 1 · WebSocket',
      'via Town · REALITY',
    ]);
  });

  test('one slice left is named too; names off, or a body no format reads, comes back as it was', () => {
    const one = { mode: 'freedom-ws', content: link('via CDN 1') };
    expect(linkNames(mergeBundleBodies(nameSlices([one], naming).slices).content)).toEqual([
      'via CDN 1 · WebSocket',
    ]);
    expect(nameSlices([one], null)).toEqual({ slices: [one], method: null });
    const odd = { mode: 'freedom-ws', content: '<html>' };
    expect(nameSlices([odd], naming)).toEqual({ slices: [odd], method: null });
  });
});
