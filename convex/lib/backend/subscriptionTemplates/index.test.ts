import { describe, expect, test } from 'vitest';
import YAML from 'yaml';
import {
  SUBSCRIPTION_TEMPLATES,
  TEMPLATE_FAMILIES,
  base64Utf8,
  desiredTemplateBody,
  shippedTemplateHashes,
  stageShippedTemplates,
  subscriptionTemplates,
  templateDrift,
  templateHash,
  templatesOutdated,
  type TemplateFamily,
} from './index';
import { CLASH_YAML } from './CLASH';
import {
  NODE_RESOLVER_PLACEHOLDER,
  TEMPLATE_DNS_DEFAULTS,
  sameTemplateDns,
  viaNodeResolver,
  type TemplateDns,
} from './dns';
import { LOCAL_NETWORK_V4, LOCAL_NETWORK_V6 } from './localNetwork';
import { MIHOMO_YAML } from './MIHOMO';
import { SINGBOX_JSON, singboxTemplate } from './SINGBOX';
import { sha256Hex } from '../../crypto';
import { BACKEND_TEMPLATE_GROUP } from '../../memberEntryNames';

describe('the local proxy of every template FCP ships', () => {
  test('answers the device only, never others on its network', () => {
    // An open LAN port is an unauthenticated proxy: anyone on a shared network
    // could use the member's tunnel or fingerprint the device.
    for (const f of TEMPLATE_FAMILIES) {
      const d = SUBSCRIPTION_TEMPLATES[f];
      if (d.kind === 'yaml') {
        const doc = YAML.parse(d.body) as Record<string, unknown>;
        expect(doc['allow-lan'] ?? false, f).toBe(false);
        if (doc['external-controller'] !== undefined)
          expect(String(doc['external-controller']), f).toMatch(/^127\.0\.0\.1:/);
      } else {
        const inbounds = (d.body as { inbounds?: { listen?: string }[] }).inbounds ?? [];
        for (const i of inbounds)
          if (i.listen !== undefined) expect(['127.0.0.1', '::1'], f).toContain(i.listen);
      }
    }
  });
});

describe('subscription templates', () => {
  test('every family has a body and the YAML ones keep the splice anchors byte-exact', () => {
    for (const f of TEMPLATE_FAMILIES) {
      const d = SUBSCRIPTION_TEMPLATES[f];
      if (d.kind === 'yaml') expect(d.body).toContain('proxies: # LEAVE THIS LINE!');
      else expect(d.body).toBeTypeOf('object');
    }
  });

  test('base64 is standard and UTF-8 (the arrow in the group name survives)', () => {
    expect(base64Utf8('→ Remnawave')).toBe('4oaSIFJlbW5hd2F2ZQ==');
  });

  test('drift: JSON structurally, YAML by its base64 body', () => {
    const singbox = SUBSCRIPTION_TEMPLATES.SINGBOX;
    const live = {
      templateJson: JSON.parse(JSON.stringify(singbox.body)),
      encodedTemplateYaml: null,
    };
    expect(templateDrift(live, singbox)).toBe(false);
    expect(
      templateDrift({ ...live, templateJson: { ...live.templateJson, log: {} } }, singbox),
    ).toBe(true);

    const mihomo = SUBSCRIPTION_TEMPLATES.MIHOMO;
    const body = desiredTemplateBody(mihomo);
    expect('encodedTemplateYaml' in body).toBe(true);
    const yamlLive = {
      templateJson: null,
      encodedTemplateYaml: (body as { encodedTemplateYaml: string }).encodedTemplateYaml,
    };
    expect(templateDrift(yamlLive, mihomo)).toBe(false);
    expect(
      templateDrift({ templateJson: null, encodedTemplateYaml: base64Utf8('x') }, mihomo),
    ).toBe(true);
    expect(templateDrift({ templateJson: null, encodedTemplateYaml: null }, mihomo)).toBe(true);
  });

  test('apart from the selector group, no template names the backend product', () => {
    // The group's name is renamed in what members receive; nothing else in a
    // template is, and a member can read the raw body (docs/privacy.md §5c).
    for (const f of TEMPLATE_FAMILIES) {
      const d = SUBSCRIPTION_TEMPLATES[f];
      const text = d.kind === 'yaml' ? d.body : JSON.stringify(d.body);
      expect(text.replaceAll('→ Remnawave', ''), f).not.toMatch(/remnawave/i);
    }
    expect(SINGBOX_JSON.experimental.cache_file).toMatchObject({
      path: 'cache.db',
      cache_id: 'default',
    });
  });

  test('outdated: anything not matched, or matched under a template FCP no longer ships', async () => {
    const shipped = await shippedTemplateHashes(TEMPLATE_DNS_DEFAULTS);
    expect(shipped.SINGBOX).toBe(await templateHash(SUBSCRIPTION_TEMPLATES.SINGBOX));
    const matched = TEMPLATE_FAMILIES.map((family) => ({
      family,
      hash: shipped[family],
      state: 'matched',
    }));
    expect(templatesOutdated(matched, shipped)).toBe(false);
    expect(templatesOutdated([], shipped)).toBe(false);
    expect(templatesOutdated([{ ...matched[0]!, hash: 'an-earlier-release' }], shipped)).toBe(true);
    expect(templatesOutdated([{ ...matched[1]!, state: 'drifted' }], shipped)).toBe(true);
    expect(templatesOutdated([{ ...matched[2]!, state: 'refused' }], shipped)).toBe(true);
    expect(templatesOutdated([{ family: 'GONE', hash: 'x', state: 'matched' }], shipped)).toBe(
      false,
    );
  });

  test('staging: an entry FCP ships differently takes the new hash, not matched; the rest stay', () => {
    const shipped = { SINGBOX: 'new', MIHOMO: 'm' };
    expect(
      stageShippedTemplates(
        [
          { family: 'SINGBOX', hash: 'old', state: 'matched' as const },
          { family: 'MIHOMO', hash: 'm', state: 'refused' as const },
          { family: 'GONE', hash: 'x', state: 'matched' as const },
        ],
        shipped,
      ),
    ).toEqual([
      { family: 'SINGBOX', hash: 'new', state: 'drifted' },
      { family: 'MIHOMO', hash: 'm', state: 'refused' },
      { family: 'GONE', hash: 'x', state: 'matched' },
    ]);
  });
});

describe('DNS in the templates', () => {
  const custom: TemplateDns = { tunnel: '9.9.9.9' };
  type Server = { type: string; tag: string; server?: string; detour?: string };
  type Singbox = {
    dns: { servers: Server[]; final?: string };
    route: { default_domain_resolver: { server: string } };
    outbounds: { tag: string; type: string }[];
  };
  type ClashDns = { dns: Record<string, unknown> };
  const yamlDns = (f: TemplateFamily, dns: TemplateDns) => {
    const d = subscriptionTemplates(dns)[f];
    if (d.kind !== 'yaml') throw new Error(`${f} is not YAML`);
    return (YAML.parse(d.body) as ClashDns).dns;
  };

  test('with the defaults, the Mihomo and Clash bodies are byte for byte what ships', async () => {
    // A backend holds these as their base64: one moved byte re-installs the
    // template on every backend and moves the hash activation evidence records.
    expect(await sha256Hex(MIHOMO_YAML)).toBe(
      'ccbed165835b163a1c6c162e259332071b8251496c3ab89e923f0cfdee4f0eaa',
    );
    expect(await sha256Hex(CLASH_YAML)).toBe(
      '08a21af14a31aaabe167405c7da5d9e1e9f69b1083e0c544531f8fe53f8c177a',
    );
  });

  test('where the nodes answer DNS, every template names the placeholder, sing-box in plain DNS', async () => {
    const via = viaNodeResolver();
    expect(via).toEqual({ tunnel: '192.0.2.53', viaNode: true });
    for (const f of ['MIHOMO', 'STASH'] as const)
      expect(yamlDns(f, via).nameserver).toEqual([NODE_RESOLVER_PLACEHOLDER]);
    const sb = subscriptionTemplates(via).SINGBOX;
    if (sb.kind !== 'json') throw new Error('SINGBOX is not JSON');
    const servers = (sb.body as Singbox).dns.servers;
    expect(servers[0]).toEqual({
      type: 'udp',
      tag: 'tunnel-dns',
      server: '192.0.2.53',
      detour: '→ Remnawave',
    });
    // Everywhere else it stays DNS over TLS to the setting.
    const plain = subscriptionTemplates(TEMPLATE_DNS_DEFAULTS).SINGBOX;
    if (plain.kind !== 'json') throw new Error('SINGBOX is not JSON');
    expect((plain.body as Singbox).dns.servers[0]!.type).toBe('tls');
    // A different template on such a backend (re-synced), the same old Clash body.
    const a = await shippedTemplateHashes(TEMPLATE_DNS_DEFAULTS);
    const b = await shippedTemplateHashes(via);
    for (const f of ['SINGBOX', 'MIHOMO', 'STASH'] as const) expect(b[f]).not.toBe(a[f]);
    expect(b.CLASH).toBe(a.CLASH);
    expect(sameTemplateDns(via, { tunnel: '192.0.2.53' })).toBe(false);
  });

  test('no template names a resolver for the member’s own network', () => {
    for (const dns of [TEMPLATE_DNS_DEFAULTS, custom]) {
      // Mihomo and Stash find a server with the device's own DNS; the one
      // resolver they name is the tunnel resolver, asked through the tunnel.
      for (const f of ['MIHOMO', 'STASH'] as const) {
        const d = yamlDns(f, dns);
        expect(d['proxy-server-nameserver'], f).toEqual(['system']);
        expect(d.nameserver, f).toEqual([dns.tunnel]);
        // It only looks up resolvers given by name; none is.
        expect(d, f).not.toHaveProperty('default-nameserver');
      }
      // The legacy Clash core cannot send its resolver through the tunnel, so
      // it has no DNS section at all and uses the device's own.
      const clash = subscriptionTemplates(dns).CLASH;
      if (clash.kind !== 'yaml') throw new Error('CLASH is not YAML');
      expect(YAML.parse(clash.body)).not.toHaveProperty('dns');
      expect(clash.body).toContain('proxies: # LEAVE THIS LINE!');
      // sing-box: its server-name lookup is the `local` type, which names no address.
      const sb = singboxTemplate(dns) as Singbox;
      const local = sb.dns.servers.find((x) => x.tag === sb.route.default_domain_resolver.server);
      expect(local).toEqual({ type: 'local', tag: 'local' });
    }
  });

  test('Mihomo and Stash send the tunnel resolver’s queries through the tunnel', () => {
    for (const dns of [TEMPLATE_DNS_DEFAULTS, custom]) {
      // respect-rules routes the nameserver queries like any traffic (here:
      // through the tunnel). Mihomo refuses it without proxy-server-nameserver.
      expect(yamlDns('MIHOMO', dns)['respect-rules']).toBe(true);
      // Stash: the same, under its own name for it.
      expect(yamlDns('STASH', dns)['follow-rule']).toBe(true);
    }
  });

  test('Mihomo: fake addresses for every name but local ones and the Windows connectivity check', () => {
    // A name on this list gets a real answer. The Windows check compares the
    // real answer and reports no internet otherwise.
    expect(yamlDns('MIHOMO', TEMPLATE_DNS_DEFAULTS)['fake-ip-filter']).toEqual([
      '*.lan',
      '*.msftconnecttest.com',
      '*.msftncsi.com',
    ]);
  });
  test('sing-box sends every other query through the tunnel, never from the device', () => {
    for (const dns of [TEMPLATE_DNS_DEFAULTS, custom]) {
      const body = singboxTemplate(dns) as Singbox;
      // No `final`: the first server is the default, the one a query no rule names goes to.
      expect(body.dns.final).toBeUndefined();
      const first = body.dns.servers[0]!;
      expect(first).toEqual({
        type: 'tls',
        tag: 'tunnel-dns',
        server: dns.tunnel,
        detour: BACKEND_TEMPLATE_GROUP,
      });
      // The detour names a group that exists: a dangling one stops sing-box from starting.
      expect(body.outbounds.find((o) => o.tag === first.detour)?.type).toBe('selector');
      // Every server an app reaches over the network either goes through the
      // tunnel or is the one that looks up server names.
      for (const s of body.dns.servers) {
        if (s.type === 'fakeip') continue;
        const viaTunnel = s.detour === BACKEND_TEMPLATE_GROUP;
        const findsServers = s.tag === body.route.default_domain_resolver.server;
        expect(viaTunnel !== findsServers, s.tag).toBe(true);
      }
    }
  });

  test('a changed tunnel resolver changes every template that names it', async () => {
    const before = await shippedTemplateHashes(TEMPLATE_DNS_DEFAULTS);
    const after = await shippedTemplateHashes(custom);
    for (const f of ['SINGBOX', 'MIHOMO', 'STASH'] as const)
      expect(after[f], f).not.toBe(before[f]);
    // The legacy Clash body names no resolver.
    expect(after.CLASH).toBe(before.CLASH);
  });

  test('the default export is the default settings', () => {
    expect(SUBSCRIPTION_TEMPLATES).toEqual(subscriptionTemplates(TEMPLATE_DNS_DEFAULTS));
    expect(SINGBOX_JSON).toEqual(singboxTemplate(TEMPLATE_DNS_DEFAULTS));
  });
});

describe('what leaves the tunnel', () => {
  const local = [
    ...LOCAL_NETWORK_V4.map((r) => `IP-CIDR,${r},DIRECT,no-resolve`),
    ...LOCAL_NETWORK_V6.map((r) => `IP-CIDR6,${r},DIRECT,no-resolve`),
  ];

  test('Clash, Mihomo and Stash: only the member’s own network goes direct', () => {
    for (const f of TEMPLATE_FAMILIES) {
      const d = SUBSCRIPTION_TEMPLATES[f];
      if (d.kind !== 'yaml') continue;
      const rules = (YAML.parse(d.body) as { rules: string[] }).rules;
      // Every rule names its target last, unless it carries an option after it.
      const target = (r: string) => {
        const parts = r.split(',');
        return parts.at(-1) === 'no-resolve' ? parts.at(-2) : parts.at(-1);
      };
      expect(
        rules.filter((r) => target(r) === 'DIRECT'),
        f,
      ).toEqual(local);
      // The local ranges come first, so no other rule can claim them.
      expect(rules.slice(0, local.length), f).toEqual(local);
      // Nothing else bypasses the proxy: a refusal (Stash's QUIC, which apps
      // retry over TCP) is allowed, and the catch-all is the proxy group.
      const rest = rules.slice(local.length, -1);
      for (const r of rest) expect(target(r), `${f}: ${r}`).toBe('REJECT');
      expect(rules.at(-1), f).toBe(`MATCH,${BACKEND_TEMPLATE_GROUP}`);
    }
  });

  test('sing-box: the only direct rule is private addresses', () => {
    const rules = (SINGBOX_JSON as { route: { rules: Record<string, unknown>[] } }).route.rules;
    expect(rules.filter((r) => r.outbound === 'direct')).toEqual([
      { outbound: 'direct', ip_is_private: true },
    ]);
  });

  test('sing-box: nothing else in the template dials direct', () => {
    // Every `detour` (DNS servers, the dashboard download, any later one) and
    // every `outbound` anywhere in the config: only the private-address rule
    // may name `direct`. The dashboard download once went direct, looking
    // GitHub up with the device's DNS outside the tunnel.
    const found: string[] = [];
    const walk = (v: unknown, path: string) => {
      if (Array.isArray(v)) v.forEach((x, i) => walk(x, `${path}[${i}]`));
      else if (v && typeof v === 'object')
        for (const [k, x] of Object.entries(v)) {
          if (/(^|_)(detour|outbound)$/.test(k) && x === 'direct') found.push(`${path}.${k}`);
          walk(x, `${path}.${k}`);
        }
    };
    for (const viaNode of [false, true]) {
      found.length = 0;
      walk(singboxTemplate({ tunnel: '192.0.2.53', viaNode }), '');
      expect(found, `viaNode ${viaNode}`).toEqual(['.route.rules[2].outbound']);
    }
    const ui = (SINGBOX_JSON as { experimental: { clash_api: Record<string, unknown> } })
      .experimental.clash_api;
    expect(ui.external_ui_download_detour).toBe(BACKEND_TEMPLATE_GROUP);
  });
});
