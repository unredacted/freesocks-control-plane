import { describe, expect, it, vi } from 'vitest';

// The shared error copy is i18n-backed (a Svelte runes module); this file pins the edge wording only.
vi.mock('../../../../lib/errors', () => ({ apiErrorMessage: () => 'shared copy' }));

import { ApiCallError } from '../../../../lib/api';
import {
  EdgeRefusalError,
  InputProblemError,
  edgeErrorMessage,
  liveRefreshFailure,
} from './edgeErrors';

describe('edgeErrorMessage', () => {
  const refused = (code: string, status = 409) =>
    new ApiCallError(status, { error: { code, message: 'raw server text' } });

  it('words a refusal code from the shared table as what happened plus what to do', () => {
    const line = edgeErrorMessage(refused('edge.listener_in_use'));
    expect(line).toBe(
      'Addresses still use this transport. Destroy or delete those addresses first (Addresses tab), then try again.',
    );
    expect(edgeErrorMessage(new EdgeRefusalError('edge.node_already_bound'))).toBe(
      'This node is already fronted.',
    );
  });

  it('words a throttled call whatever code it carries', () => {
    for (const err of [refused('edge.anything', 429), refused('rate_limited', 429)]) {
      expect(edgeErrorMessage(err)).toContain('asked too often');
    }
  });

  it('shows the server reason in place of the fix when the refusal carries one', () => {
    const unusable = new ApiCallError(409, {
      error: { code: 'edge.location_unusable', message: 'That zone is paused at the provider' },
    });
    expect(edgeErrorMessage(unusable)).toBe(
      'The provider reached that zone, but it cannot be used now. That zone is paused at the provider.',
    );
    // No message (an `{ ok: false }` refusal, or an empty one): the generic fix stands in.
    expect(edgeErrorMessage(new EdgeRefusalError('edge.location_unusable'))).toBe(
      'The provider reached that zone, but it cannot be used now. Fix the zone at the provider, then add the location again.',
    );
    const blank = new ApiCallError(409, {
      error: { code: 'edge.dns_account_unusable', message: ' ' },
    });
    expect(edgeErrorMessage(blank)).toBe(
      'That DNS account cannot hold the records of this location. Pick a DNS account that can host DNS records and is switched on.',
    );
    // A refusal without the flag keeps its own words, never the raw server text.
    expect(edgeErrorMessage(refused('edge.hostname_not_in_zone'))).not.toContain('raw server text');
  });

  it('keeps label plus fix for the status codes', () => {
    expect(edgeErrorMessage(refused('edge.pool_empty'))).toBe('Pool empty. Put an address in use.');
  });
});

describe('InputProblemError', () => {
  it('what the form found wrong reads as its own words', () => {
    expect(edgeErrorMessage(new InputProblemError('Healthy after: at most 10.'))).toBe(
      'Healthy after: at most 10.',
    );
  });
});

describe('liveRefreshFailure', () => {
  it('says the provider could not be read, then why, with no dash', () => {
    const line = liveRefreshFailure(
      new ApiCallError(400, { error: { code: 'edge.unmanaged', message: 'x' } }),
    );
    expect(line.startsWith('The provider could not be read just now. ')).toBe(true);
    expect(line).not.toMatch(/\u2014|\u2013/);
    // Anything else (a provider code, the generic 400) still reads as a sentence.
    expect(
      liveRefreshFailure(new ApiCallError(400, { error: { code: 'admin.error', message: 'm' } })),
    ).toBe('The provider could not be read just now. Shared copy.');
  });
});
