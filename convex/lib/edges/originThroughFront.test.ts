import { describe, expect, test } from 'vitest';
import { frontCheckSaysNodeDown } from './originThroughFront';

describe('frontCheckSaysNodeDown', () => {
  test('the front answered and the node behind it did not: an outage behind the front', () => {
    for (const code of ['timeout_transport', 'timeout_vless', 'egress_failed'])
      expect(frontCheckSaysNodeDown({ ok: false, code })).toBe(true);
    for (const detail of ['502', '503', '504'])
      expect(frontCheckSaysNodeDown({ ok: false, code: 'front_error', detail })).toBe(true);
  });

  test('a pass, a failure at the front itself, or no session at all says nothing about the node', () => {
    expect(frontCheckSaysNodeDown({ ok: true })).toBe(false);
    // A pass never counts, whatever else it carries.
    expect(frontCheckSaysNodeDown({ ok: true, code: 'timeout_transport' })).toBe(false);
    for (const code of [
      'tls_failed',
      'timeout_tls',
      'timeout_close',
      'auth_failed',
      'transport_failed',
      'no_qualification_credential',
      'test_account_used_up',
      'unsupported_protocol',
      'grpc_disabled',
    ])
      expect(frontCheckSaysNodeDown({ ok: false, code })).toBe(false);
    // The front's own refusals and a missing status are no "cannot reach the origin".
    for (const detail of ['403', '404', '421', '500', 'h2', 'closed', null, undefined])
      expect(frontCheckSaysNodeDown({ ok: false, code: 'front_error', detail })).toBe(false);
    expect(frontCheckSaysNodeDown({ ok: false })).toBe(false);
  });
});
