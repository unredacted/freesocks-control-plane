import { describe, expect, it } from 'vitest';
import {
  REALITY_REFUSAL_CAUSES,
  realityClientRefusal,
  type RealityClientRefusal,
} from '../../shared/contracts/realityClients';
import { REALITY_TEST_ADVICE, realityAlertWords, realityRefusalWords } from './realityClientWords';

const judged = (min: string | null, max: string | null, core: string | null) =>
  realityClientRefusal({ minClientVer: min, maxClientVer: max }, core)!;
/** A verdict stored before the key share stopped being a refusal (read until the next look). */
const storedKeyShare: RealityClientRefusal = {
  refuses: ['singbox'],
  reasons: [{ cause: 'core_key_share', families: ['singbox'] }],
  xrayVersion: '26.9.9',
  minClientVer: '1.8.1',
  maxClientVer: null,
};

describe('REALITY alert summaries', () => {
  it('names the relevant change for the observed Xray version', () => {
    expect(realityAlertWords(judged(null, null, 'Xray 26.7.28'))).toBe(
      'Xray 26.7.28 blocks sing-box and Mihomo by default. Set minClientVer to 1.8.1 in the backend’s realitySettings.',
    );
    const handshake = realityAlertWords(storedKeyShare);
    expect(handshake).toContain('sing-box users need an up-to-date app');
    expect(handshake).not.toMatch(/Mihomo|minClientVer/);
  });

  it('distinguishes a known version restriction from a possible failure on the same transport', () => {
    const mixed = realityAlertWords(judged(null, '1.8.1', null));
    expect(mixed).toContain('blocks Mihomo');
    expect(mixed).toContain('sing-box may fail to connect');
    expect(mixed).not.toContain('blocks sing-box');
  });
});

describe('realityRefusalWords', () => {
  it('names the families, why, and the one setting that lets them in', () => {
    const w = realityRefusalWords(judged(null, null, '26.7.28'));
    expect(w.title).toBe(
      'Refuses sing-box (Hiddify, Karing) and Mihomo (Clash Verge, FlClash) clients',
    );
    expect(w.why).toMatch(
      /sets no minClientVer, and Xray 26\.7\.28 then lets in only Xray clients from 26\.3\.27 on/,
    );
    expect(w.fix).toMatch(/Add "minClientVer": "1\.8\.1" to the transport's realitySettings/);
  });

  it('a bound refusing one family names only that family, and the fix that lifts it', () => {
    const min = realityRefusalWords(judged('1.8.2', null, '26.6.27'));
    expect(min.title).toBe('Refuses sing-box (Hiddify, Karing) clients');
    expect(min.why).toMatch(
      /^Its minClientVer is 1\.8\.2, above what sing-box sends \(1\.8\.1\)\./,
    );
    expect(min.fix).toBe(
      'Set "minClientVer" to "1.8.1" in the transport\'s realitySettings in the backend.',
    );
    const max = realityRefusalWords(judged('1.0.0', '1.8.1', '26.6.27'));
    expect(max.title).toBe('Refuses Mihomo (Clash Verge, FlClash) clients');
    expect(max.why).toMatch(/^Its maxClientVer is 1\.8\.1, below what Mihomo sends \(1\.8\.2\)\./);
    // Never "add minClientVer" for an upper bound.
    expect(max.fix).not.toMatch(/Add "minClientVer"/);
    expect(max.fix).toMatch(/Remove "maxClientVer".*or raise it to 1\.8\.2 or above/);
  });

  it('opposite bounds give both reasons and both fixes', () => {
    const w = realityRefusalWords(judged('1.8.2', '1.8.1', '26.6.27'));
    expect(w.title).toMatch(/^Refuses sing-box .* and Mihomo .* clients$/);
    expect(w.why).toMatch(/minClientVer is 1\.8\.2, above what sing-box sends/);
    expect(w.why).toMatch(/maxClientVer is 1\.8\.1, below what Mihomo sends/);
    expect(w.fix).toMatch(/Set "minClientVer" to "1\.8\.1"/);
    expect(w.fix).toMatch(/Remove "maxClientVer"/);
  });

  it('a stored key-share verdict says old sing-box apps need an update, not a transport change', () => {
    const w = realityRefusalWords(storedKeyShare);
    expect(w.title).toBe('Refuses sing-box (Hiddify, Karing) clients');
    expect(w.why).toMatch(
      /From Xray 26\.9\.8 on \(this node runs 26\.9\.9\).*X25519MLKEM768.*1\.14\.5/,
    );
    expect(w.fix).toMatch(/^Members on an older sing-box app update it/);
  });

  it('an unknown Xray version only may refuse them', () => {
    const w = realityRefusalWords(judged(null, null, null));
    expect(w.title).toMatch(/^May refuse /);
    expect(w.why).toMatch(/could not read the node's Xray version.*26\.7\.11 to 26\.7\.28/);
    // With "minClientVer": "1.8.1" no core rule is left that could refuse anyone.
    expect(realityClientRefusal({ minClientVer: '1.8.1', maxClientVer: null }, null)).toBeNull();
  });

  it('has words for every cause, and no em-dash anywhere', () => {
    for (const cause of REALITY_REFUSAL_CAUSES) {
      const r: RealityClientRefusal = {
        refuses: ['singbox', 'mihomo'],
        reasons: [{ cause, families: ['singbox', 'mihomo'] }],
        xrayVersion: '26.7.28',
        minClientVer: '1.8.2',
        maxClientVer: '1.8.1',
      };
      const w = realityRefusalWords(r);
      for (const s of [w.title, w.why, w.fix]) {
        expect(s.trim()).toBeTruthy();
        expect(s).not.toContain('—');
      }
    }
    expect(REALITY_TEST_ADVICE).not.toContain('—');
    expect(REALITY_TEST_ADVICE).toMatch(/sing-box or Mihomo/);
  });
});
