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
import { TEMPLATE_DNS_DEFAULTS, type TemplateDns } from './dns';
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

describe('the resolvers the templates name', () => {
  const custom: TemplateDns = {
    direct: ['9.9.9.9', '149.112.112.112', '8.8.4.4'],
    tunnel: '9.9.9.9',
  };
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
      '7469ebd0a8ee4ecd3c524ad7d0eb9f944a0e424dfea65354a65aca3d3e876d1b',
    );
    expect(await sha256Hex(CLASH_YAML)).toBe(
      '4c04f9522e0accf1fc1417a362cd498228a1a4775c7282aa40be0fdcc1a2a228',
    );
  });

  test('every YAML family names the direct resolvers, in order, and still parses', () => {
    const templates = subscriptionTemplates(custom);
    for (const f of TEMPLATE_FAMILIES) {
      const d = templates[f];
      if (d.kind !== 'yaml') continue;
      const dns = (YAML.parse(d.body) as ClashDns).dns;
      expect(dns.nameserver, f).toEqual(custom.direct);
      // Every resolver here is an address: a list that looks up resolvers'
      // names has nothing to do, so none is shipped.
      expect(dns, f).not.toHaveProperty('default-nameserver');
      expect(d.body, f).toContain('proxies: # LEAVE THIS LINE!');
      for (const gone of TEMPLATE_DNS_DEFAULTS.direct) expect(d.body, f).not.toContain(gone);
    }
  });

  test('Mihomo sends DNS through the tunnel; only server names are looked up from the device', () => {
    for (const dns of [TEMPLATE_DNS_DEFAULTS, custom]) {
      const m = yamlDns('MIHOMO', dns);
      // respect-rules routes the resolvers' queries like any other traffic
      // (here: the one rule, through the tunnel). Mihomo refuses it without a
      // resolver for server names, which is the one lookup made from the device.
      expect(m['respect-rules']).toBe(true);
      expect(m['proxy-server-nameserver']).toEqual(dns.direct);
      // Stash finds server names the same way (its option that sends other
      // queries through the tunnel is not documented well enough to ship).
      expect(yamlDns('STASH', dns)['proxy-server-nameserver']).toEqual(dns.direct);
      // The legacy Clash core knows neither key.
      const c = yamlDns('CLASH', dns);
      expect(c).not.toHaveProperty('respect-rules');
      expect(c).not.toHaveProperty('proxy-server-nameserver');
    }
  });

  test('fake addresses for every name but local ones and the Windows connectivity check', () => {
    // A name on this list is resolved for real by the resolvers above. The
    // Windows check compares the real answer and reports no internet otherwise.
    for (const f of ['MIHOMO', 'CLASH'] as const)
      expect(yamlDns(f, TEMPLATE_DNS_DEFAULTS)['fake-ip-filter'], f).toEqual([
        '*.lan',
        '*.msftconnecttest.com',
        '*.msftncsi.com',
      ]);
  });

  test('sing-box asks the first direct resolver for a server’s name, from the device', () => {
    const body = singboxTemplate(custom) as Singbox;
    const local = body.dns.servers.find((s) => s.tag === body.route.default_domain_resolver.server);
    expect(local).toEqual({ type: 'tcp', tag: 'local', server: '9.9.9.9' });
    // No detour: this lookup is what finds the server the tunnel goes to.
    expect(local).not.toHaveProperty('detour');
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

  test('a changed setting is a changed template: every family’s hash moves', async () => {
    const before = await shippedTemplateHashes(TEMPLATE_DNS_DEFAULTS);
    const after = await shippedTemplateHashes(custom);
    for (const f of TEMPLATE_FAMILIES) expect(after[f], f).not.toBe(before[f]);
    // A tunnel resolver alone moves sing-box only: the others never name it.
    const tunnelOnly = await shippedTemplateHashes({ ...TEMPLATE_DNS_DEFAULTS, tunnel: '9.9.9.9' });
    expect(tunnelOnly.SINGBOX).not.toBe(before.SINGBOX);
    for (const f of ['MIHOMO', 'CLASH', 'STASH'] as const) expect(tunnelOnly[f]).toBe(before[f]);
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
});
