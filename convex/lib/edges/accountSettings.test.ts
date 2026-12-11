import { describe, expect, test } from 'vitest';
import { EDGE_PROVIDER_IDS } from '../edgeProviderIds';
import {
  buildCredentials,
  EDGE_CREDENTIAL_FIELDS,
  EDGE_CREDENTIAL_IDENTIFIER_FIELDS,
  EDGE_INTENT_DEFAULT_SETTINGS,
  EDGE_LOCATING_SETTINGS,
  EDGE_PLACEMENT_SCHEMAS,
  EDGE_PLACEMENT_SETTINGS,
  EDGE_SETTINGS_SCHEMAS,
  legacySettingsOf,
  locatingSettingsChanged,
  pickCredentialIdentifiers,
  placementKeysOf,
  settingsEqual,
  validatePlacement,
  withoutPlacementKeys,
} from './accountSettings';

describe('account settings: locating vs credential-identifier split', () => {
  test.each([...EDGE_PROVIDER_IDS])(
    '%s: every account settings key is exactly one of locating / credential identifier / intent default, and never a secret',
    (id) => {
      const keys = Object.keys(EDGE_SETTINGS_SCHEMAS[id].shape).filter((k) => k !== 'type');
      const locating = new Set(EDGE_LOCATING_SETTINGS[id]);
      const idents = new Set(EDGE_CREDENTIAL_IDENTIFIER_FIELDS[id]);
      const defaults = new Set(EDGE_INTENT_DEFAULT_SETTINGS[id]);
      for (const k of keys) {
        const classes = [locating.has(k), idents.has(k), defaults.has(k)].filter(Boolean).length;
        expect(classes).toBe(1);
        expect(EDGE_CREDENTIAL_FIELDS[id]).not.toContain(k);
      }
      for (const k of [...locating, ...idents, ...defaults]) expect(keys).toContain(k);
    },
  );

  test.each([...EDGE_PROVIDER_IDS])(
    '%s: the placement is exactly the placement list, never on the account, never a secret',
    (id) => {
      const keys = Object.keys(EDGE_PLACEMENT_SCHEMAS[id].shape).filter((k) => k !== 'type');
      expect([...keys].sort()).toEqual([...EDGE_PLACEMENT_SETTINGS[id]].sort());
      const account = Object.keys(EDGE_SETTINGS_SCHEMAS[id].shape);
      for (const k of keys) {
        expect(account).not.toContain(k);
        expect(EDGE_CREDENTIAL_FIELDS[id]).not.toContain(k);
      }
    },
  );

  test('a place splits off an old single-location payload; the account keeps its own keys', () => {
    const old = {
      applicationKey: 'AK',
      endpoint: 'ovh-eu',
      serviceName: 'svc',
      regionName: 'R1',
      networkId: 'n',
      subnetId: 's',
    };
    expect(placementKeysOf('ovh', old)).toEqual({
      serviceName: 'svc',
      regionName: 'R1',
      networkId: 'n',
      subnetId: 's',
    });
    expect(withoutPlacementKeys('ovh', old)).toEqual({ applicationKey: 'AK', endpoint: 'ovh-eu' });
    expect(placementKeysOf('ovh', { applicationKey: 'AK', endpoint: 'ovh-eu' })).toBeNull();
    expect(validatePlacement('upcloud', { zone: 'de-fra1' })).toMatchObject({ ok: true });
    expect(validatePlacement('upcloud', { zone: 'nowhere' })).toMatchObject({ ok: false });
  });

  test("a CDN's place is its DNS zone (and a Fastly front's DNS account): never the account's", () => {
    const zone = { zoneId: 'a'.repeat(32), zoneName: 'example.org' };
    // The old single-zone account shape splits into a first location.
    expect(placementKeysOf('cloudflare', { ...zone, accountId: 'b'.repeat(32) })).toEqual(zone);
    expect(withoutPlacementKeys('cloudflare', { ...zone, accountId: 'b'.repeat(32) })).toEqual({
      accountId: 'b'.repeat(32),
    });
    expect(validatePlacement('cloudflare', zone)).toEqual({
      ok: true,
      placement: { type: 'cloudflare', ...zone },
    });
    // A CDN location without a zone is no place at all.
    expect(validatePlacement('cloudflare', {})).toMatchObject({ ok: false });
    expect(validatePlacement('cloudflare', { ...zone, zoneName: 'Not A Zone' })).toMatchObject({
      ok: false,
    });
    const front = { dnsAccountId: 'acct-dns', ...zone, tlsConfigurationId: 'tls-1' };
    expect(validatePlacement('fastly', front)).toMatchObject({ ok: true });
    expect(validatePlacement('fastly', { dnsAccountId: 'acct-dns' })).toMatchObject({ ok: false });
    // What is left of an old Fastly settings payload: nothing (its certificate
    // authority is a provider option now).
    expect(
      withoutPlacementKeys('fastly', { ...front, certificateAuthority: 'lets-encrypt' }),
    ).toEqual({});
  });

  test('legacy single-zone keys are found on a stored row (kept by edits until migrated)', () => {
    expect(
      legacySettingsOf('cloudflare', {
        type: 'cloudflare',
        zoneId: 'z',
        zoneName: 'example.org',
        accountId: 'a',
      }),
    ).toEqual({ zoneId: 'z', zoneName: 'example.org' });
    expect(
      legacySettingsOf('fastly', {
        type: 'fastly',
        dnsAccountId: 'd',
        certificateAuthority: 'certainly',
      }),
    ).toEqual({ dnsAccountId: 'd' });
    expect(legacySettingsOf('ovh', { type: 'ovh', endpoint: 'ovh-eu' })).toEqual({});
  });

  test('settingsEqual ignores key order recursively', () => {
    expect(
      settingsEqual(
        {
          type: 'ovh',
          serviceName: 'svc',
          regionName: 'R',
          nested: { a: 1, b: [1, { y: 2, z: 3 }] },
        },
        {
          nested: { b: [1, { z: 3, y: 2 }], a: 1 },
          regionName: 'R',
          serviceName: 'svc',
          type: 'ovh',
        },
      ),
    ).toBe(true);
    expect(settingsEqual({ a: 1 }, { a: 2 })).toBe(false);
  });

  test('locatingSettingsChanged ignores identifier, order and zone changes but sees another API endpoint', () => {
    const prev = { type: 'ovh', applicationKey: 'AK1', endpoint: 'ovh-eu' };
    expect(locatingSettingsChanged('ovh', { ...prev, applicationKey: 'AK2' }, prev)).toBe(false);
    const reordered = Object.fromEntries(Object.entries(prev).reverse());
    expect(locatingSettingsChanged('ovh', reordered, prev)).toBe(false);
    // The endpoint the key was issued for locates every edge of the account.
    expect(locatingSettingsChanged('ovh', { ...prev, endpoint: 'ovh-ca' }, prev)).toBe(true);
    // A region is a location's: never an account's locating setting.
    expect(locatingSettingsChanged('ovh', { ...prev, regionName: 'R2' }, prev)).toBe(false);
    // A zone is a location's: another zone never moves a CDN account.
    const cf = { type: 'cloudflare', zoneId: 'a'.repeat(32), zoneName: 'example.org' };
    expect(locatingSettingsChanged('cloudflare', { ...cf, zoneId: 'b'.repeat(32) }, cf)).toBe(
      false,
    );
    expect(
      locatingSettingsChanged(
        'scaleway',
        { type: 'scaleway', accessKey: 'SCWB', zone: 'fr-par-1' },
        { type: 'scaleway', accessKey: 'SCWA', zone: 'fr-par-1' },
      ),
    ).toBe(false);
  });

  test('pickCredentialIdentifiers keeps only the provider identifier fields, trimmed, non-blank', () => {
    expect(
      pickCredentialIdentifiers('scaleway', {
        accessKey: ' SCWNEW ',
        zone: 'nl-ams-1',
        secretKey: 'x',
      }),
    ).toEqual({ accessKey: 'SCWNEW' });
    expect(pickCredentialIdentifiers('ovh', { applicationKey: '', regionName: 'R' })).toEqual({});
    expect(pickCredentialIdentifiers('gcore', { apiKey: 'k' })).toEqual({});
  });
});

describe('EdgeOne: an optional session token and an optional DNS account', () => {
  test('a CAM key alone, or with an STS session token; never without its SecretKey', () => {
    expect(buildCredentials('edgeone', { secretKey: 'k1' })).toEqual({
      ok: true,
      credentials: { type: 'edgeone', secretKey: 'k1' },
    });
    expect(buildCredentials('edgeone', { secretKey: 'k1', sessionToken: 't1' })).toEqual({
      ok: true,
      credentials: { type: 'edgeone', secretKey: 'k1', sessionToken: 't1' },
    });
    expect(buildCredentials('edgeone', { sessionToken: 't1' })).toEqual({
      ok: false,
      missing: ['secretKey'],
    });
  });

  test('an update keeps the token with its key, and drops it with a new key that brings none', () => {
    const stored = { type: 'edgeone', secretKey: 'k1', sessionToken: 't1' };
    expect(buildCredentials('edgeone', {}, stored)).toMatchObject({
      credentials: { secretKey: 'k1', sessionToken: 't1' },
    });
    expect(buildCredentials('edgeone', { sessionToken: 't2' }, stored)).toMatchObject({
      credentials: { secretKey: 'k1', sessionToken: 't2' },
    });
    const fresh = buildCredentials('edgeone', { secretKey: 'k2' }, stored);
    expect(fresh).toEqual({ ok: true, credentials: { type: 'edgeone', secretKey: 'k2' } });
  });

  test('a location is an EdgeOne zone, with a DNS account and its zone only together', () => {
    const base = { zoneId: 'zone-2abcdef01234', zoneName: 'example.org' };
    expect(validatePlacement('edgeone', base).ok).toBe(true);
    expect(
      validatePlacement('edgeone', {
        ...base,
        dnsAccountId: 'acct',
        dnsZoneId: '0123456789abcdef0123456789abcdef',
      }).ok,
    ).toBe(true);
    expect(validatePlacement('edgeone', { ...base, dnsAccountId: 'acct' }).ok).toBe(false);
    expect(validatePlacement('edgeone', { ...base, zoneId: 'example.org' }).ok).toBe(false);
  });

  test('the SecretId is a credential identifier, the site locates the account', () => {
    expect(
      EDGE_SETTINGS_SCHEMAS.edgeone.safeParse({ type: 'edgeone', secretId: 'AKIDabcdef0123456789' })
        .success,
    ).toBe(true);
    // A key without the old AKID prefix is accepted too.
    expect(
      EDGE_SETTINGS_SCHEMAS.edgeone.safeParse({ type: 'edgeone', secretId: 'IKIDabcdef0123456789' })
        .success,
    ).toBe(true);
    expect(
      EDGE_SETTINGS_SCHEMAS.edgeone.safeParse({ type: 'edgeone', secretId: 'secret' }).success,
    ).toBe(false);
    expect(
      EDGE_SETTINGS_SCHEMAS.edgeone.safeParse({ type: 'edgeone', secretId: 'AKID abc-def 0123' })
        .success,
    ).toBe(false);
    expect(pickCredentialIdentifiers('edgeone', { secretId: ' AKIDx ', site: 'china' })).toEqual({
      secretId: 'AKIDx',
    });
    expect(locatingSettingsChanged('edgeone', { site: 'china' }, { site: 'intl' })).toBe(true);
  });
});

describe('Project Shield: one site, its pool, and the zone its names live in', () => {
  test('the site id locates the account; the pool is frozen per front, never a place', () => {
    expect(
      EDGE_SETTINGS_SCHEMAS.projectShield.safeParse({ type: 'projectShield', siteId: '12345' })
        .success,
    ).toBe(false);
    expect(
      locatingSettingsChanged(
        'projectShield',
        { siteId: '1234567890123456' },
        { siteId: '6543210987654321' },
      ),
    ).toBe(true);
    // A pool edit moves nothing that exists.
    expect(
      locatingSettingsChanged(
        'projectShield',
        { siteId: '1234567890123456', hostnames: ['a.example.org'] },
        { siteId: '1234567890123456', hostnames: ['b.example.org'] },
      ),
    ).toBe(false);
    expect(buildCredentials('projectShield', { apiKey: ' k1 ' })).toEqual({
      ok: true,
      credentials: { type: 'projectShield', apiKey: 'k1' },
    });
  });

  test("a location is a DNS zone, the account writing it and the site's public addresses", () => {
    const base = {
      dnsAccountId: 'acct',
      zoneId: '0123456789abcdef0123456789abcdef',
      zoneName: 'example.org',
      ipv4: '203.0.113.10',
    };
    expect(validatePlacement('projectShield', base).ok).toBe(true);
    expect(validatePlacement('projectShield', { ...base, ipv6: '2001:db8::10' }).ok).toBe(true);
    // A Gandi zone is named by its domain.
    expect(validatePlacement('projectShield', { ...base, zoneId: 'example.org' }).ok).toBe(true);
    const { dnsAccountId: _d, ...noDns } = base;
    expect(validatePlacement('projectShield', noDns).ok).toBe(false);
    const { ipv4: _a, ...noAddress } = base;
    expect(validatePlacement('projectShield', noAddress).ok).toBe(false);
    for (const ipv4 of ['10.0.0.1', 'shield.example.org', '2001:db8::10'])
      expect(validatePlacement('projectShield', { ...base, ipv4 }).ok).toBe(false);
    expect(validatePlacement('projectShield', { ...base, ipv6: '203.0.113.10' }).ok).toBe(false);
    expect(placementKeysOf('projectShield', { siteId: '1234567890123456', ...base })).toEqual(base);
    expect(withoutPlacementKeys('projectShield', { siteId: '1234567890123456', ...base })).toEqual({
      siteId: '1234567890123456',
    });
  });
});
