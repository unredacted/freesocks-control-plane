import { describe, expect, test } from 'vitest';
import { headerPill } from './nodePageWords';

describe('the header pill', () => {
  test('one word per state, and a count of warnings that matches Action needed', () => {
    expect(headerPill('green', 0)).toEqual({ kind: 'ok', label: 'Healthy' });
    expect(headerPill('green', 1)).toEqual({ kind: 'warn', label: 'Works, 1 warning' });
    expect(headerPill('amber', 3)).toEqual({ kind: 'warn', label: 'Works, 3 warnings' });
    expect(headerPill('amber', 0)).toEqual({ kind: 'warn', label: 'Needs a look' });
    expect(headerPill('red', 2)).toEqual({ kind: 'bad', label: 'Down' });
    expect(headerPill('blue', 0)).toEqual({ kind: 'busy', label: 'Setting up' });
    expect(headerPill('grey', 0)).toEqual({ kind: 'muted', label: 'Off' });
  });
});

describe('transport card facts', async () => {
  const { transportPill, sniFact, encryptionFact } = await import('./nodePageWords');
  test('the state pill', () => {
    expect(transportPill('green')).toEqual({ kind: 'ok', label: 'Running' });
    expect(transportPill('amber').kind).toBe('warn');
    expect(transportPill('grey')).toEqual({ kind: 'muted', label: 'Not reached' });
  });
  test('the SNI list', () => {
    expect(sniFact({ reality: false, names: 0, list: null })).toEqual({
      tone: 'muted',
      text: 'Not used',
    });
    expect(sniFact({ reality: true, names: 14, list: { label: 'Europe list' } }).text).toBe(
      'Europe list',
    );
    expect(sniFact({ reality: true, names: 3, list: null }).text).toBe('3 SNIs, set by hand');
    expect(sniFact({ reality: true, names: 3, list: 'unknown' }).text).toBe('Not known yet');
    expect(sniFact({ reality: true, names: 0, list: null }).text).toBe('None yet');
  });
  test('encryption', () => {
    expect(encryptionFact({ encrypted: false, twin: false, hasTwin: false }).text).toBe('Off');
    expect(encryptionFact({ encrypted: false, twin: false, hasTwin: true }).text).toBe(
      'Twin on, old apps plain',
    );
    expect(encryptionFact({ encrypted: true, twin: true, hasTwin: true }).text).toBe(
      'Encrypted twin',
    );
    expect(encryptionFact({ encrypted: false, twin: true, hasTwin: true })).toEqual({
      tone: 'warn',
      text: 'Twin, not encrypted',
    });
    expect(encryptionFact({ encrypted: true, twin: false, hasTwin: false }).text).toBe('On');
  });
  test('encryption on a REALITY transport is never a bare Off', () => {
    const plain = encryptionFact({ encrypted: false, twin: false, hasTwin: false, reality: true });
    expect(plain.tone).toBe('ok');
    expect(plain.text).toBe('REALITY, end to end');
    expect(plain.hint).toContain('VLESS Encryption');
    // The layer itself, and a twin, still say what they are.
    expect(
      encryptionFact({ encrypted: true, twin: false, hasTwin: false, reality: true }).text,
    ).toBe('On');
    expect(
      encryptionFact({ encrypted: false, twin: true, hasTwin: true, reality: true }).text,
    ).toBe('Twin, not encrypted');
    expect(
      encryptionFact({ encrypted: false, twin: false, hasTwin: true, reality: true }).text,
    ).toBe('Twin on, old apps plain');
    // Without REALITY the stream is open to whatever ends the TLS.
    expect(
      encryptionFact({ encrypted: false, twin: false, hasTwin: false, reality: false }),
    ).toMatchObject({ tone: 'muted', text: 'Off' });
  });
});
