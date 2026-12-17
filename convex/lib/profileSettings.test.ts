import { describe, expect, test } from 'vitest';
import YAML from 'yaml';
import { CLASH_YAML } from './backend/subscriptionTemplates/CLASH';
import { MIHOMO_YAML } from './backend/subscriptionTemplates/MIHOMO';
import { SINGBOX_JSON } from './backend/subscriptionTemplates/SINGBOX';
import { encodeBase64 } from './edges/render/base64';
import { finishMemberBody } from './subscriptionDelivery';
import {
  applyProfileSettings,
  DEFAULT_PROFILE_SETTINGS,
  hasProfileSettings,
  OWN_RESOLVER_DNS_MODE,
  profileSettingsOf,
} from './profileSettings';

type Obj = Record<string, unknown>;
const UUID = '11111111-2222-3333-4444-555555555555';
const OWN = { ownResolver: true };

// Example values only.
const PROXY: Obj = {
  name: 'entry',
  type: 'vless',
  server: '192.0.2.10',
  port: 443,
  uuid: UUID,
  tls: true,
  servername: 'www.decoy.example',
  'client-fingerprint': 'chrome',
  'reality-opts': { 'public-key': 'PUBKEY', 'short-id': '0123' },
};

/** A shipped template with one proxy spliced in, as the backend serves it. */
function body(template: string = MIHOMO_YAML): string {
  const doc = YAML.parse(template) as Obj & { 'proxy-groups': Obj[] };
  doc.proxies = [PROXY];
  doc['proxy-groups'][0]!.proxies = [PROXY.name];
  return YAML.stringify(doc);
}

describe('profileSettingsOf', () => {
  test('an absent row or key is the default', () => {
    expect(profileSettingsOf(undefined)).toEqual(DEFAULT_PROFILE_SETTINGS);
    expect(profileSettingsOf(null)).toEqual(DEFAULT_PROFILE_SETTINGS);
    expect(profileSettingsOf({})).toEqual(DEFAULT_PROFILE_SETTINGS);
    expect(profileSettingsOf({ ownResolver: false })).toEqual(DEFAULT_PROFILE_SETTINGS);
    expect(profileSettingsOf({ ownResolver: true })).toEqual(OWN);
    expect(hasProfileSettings(DEFAULT_PROFILE_SETTINGS)).toBe(false);
    expect(hasProfileSettings(OWN)).toBe(true);
  });
});

describe('applyProfileSettings: own resolver', () => {
  test('the shipped Mihomo template switches to real addresses, nothing else moves', () => {
    for (const template of [MIHOMO_YAML]) {
      const before = body(template);
      const after = applyProfileSettings(before, OWN);
      const doc = YAML.parse(after) as Obj & { dns: Obj };
      expect(doc.dns['enhanced-mode']).toBe(OWN_RESOLVER_DNS_MODE);
      expect(doc.dns).not.toHaveProperty('fake-ip-range');
      expect(doc.dns).not.toHaveProperty('fake-ip-filter');
      // The rest of the DNS section and of the body is as served.
      const expected = YAML.parse(before) as Obj & { dns: Obj };
      expected.dns['enhanced-mode'] = OWN_RESOLVER_DNS_MODE;
      delete expected.dns['fake-ip-range'];
      delete expected.dns['fake-ip-filter'];
      expect(doc).toEqual(expected);
      expect(doc.dns.nameserver).toEqual(['1.1.1.1']);
      // FCP never writes a TUN block: the apps set their own.
      expect(doc).not.toHaveProperty('tun');
      // A short id that reads like a number stays the string the node expects.
      expect(((doc.proxies as Obj[])[0]!['reality-opts'] as Obj)['short-id']).toBe('0123');
    }
  });

  test('the legacy Clash template has no DNS section, so it comes back as served', () => {
    const before = body(CLASH_YAML);
    expect(applyProfileSettings(before, OWN)).toBe(before);
  });

  test('the IPv6 fake-ip keys go too', () => {
    const doc = YAML.parse(body()) as Obj & { dns: Obj };
    doc.dns['fake-ip-range6'] = 'fdfe:dcba:9876::1/64';
    doc.dns['fake-ip-filter-mode'] = 'blacklist';
    const out = YAML.parse(applyProfileSettings(YAML.stringify(doc), OWN)) as { dns: Obj };
    expect(out.dns).not.toHaveProperty('fake-ip-range6');
    expect(out.dns).not.toHaveProperty('fake-ip-filter-mode');
  });

  test('applied twice is applied once', () => {
    const once = applyProfileSettings(body(), OWN);
    expect(applyProfileSettings(once, OWN)).toBe(once);
  });

  test('default settings hand the body back verbatim', () => {
    const before = body();
    expect(applyProfileSettings(before, DEFAULT_PROFILE_SETTINGS)).toBe(before);
    expect(applyProfileSettings(before, null)).toBe(before);
    expect(applyProfileSettings(before, undefined)).toBe(before);
  });

  test('a body with no DNS section, or DNS off, comes back verbatim', () => {
    const doc = YAML.parse(body()) as Obj;
    delete doc.dns;
    const none = YAML.stringify(doc);
    expect(applyProfileSettings(none, OWN)).toBe(none);
    const off = YAML.stringify({ ...doc, dns: { enable: false, 'enhanced-mode': 'fake-ip' } });
    expect(applyProfileSettings(off, OWN)).toBe(off);
  });

  test('anything not a Clash body comes back verbatim', () => {
    const link = `vless://${UUID}@192.0.2.10:443?security=reality&type=tcp&sni=a.example#x`;
    for (const content of [
      link,
      encodeBase64(link),
      JSON.stringify(SINGBOX_JSON),
      '<html>proxies:</html>',
      'proxies: [unclosed',
      'proxies: just a string',
      '',
    ])
      expect(applyProfileSettings(content, OWN)).toBe(content);
  });

  test('a finished member body takes it the same way', () => {
    const finished = finishMemberBody(body(), null);
    const doc = YAML.parse(applyProfileSettings(finished, OWN)) as { dns: Obj; proxies: Obj[] };
    expect(doc.dns['enhanced-mode']).toBe(OWN_RESOLVER_DNS_MODE);
    // The key share the finisher asked for is kept.
    expect(doc.proxies[0]!['reality-opts']).toMatchObject({ 'support-x25519mlkem768': true });
  });
});
