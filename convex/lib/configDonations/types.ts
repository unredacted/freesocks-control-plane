/**
 * What a donation platform's adapter does (docs/config-donations.md). FCP's
 * job (convex/configDonations.ts) speaks only this; everything a platform's
 * API is particular about stays in its adapter.
 *
 * Errors carry a code from a closed set and nothing else: a platform can echo
 * the submitted link back in its answer, and a link is a working key.
 */

export type DonationErrorCode =
  /** The token was refused. */
  | 'auth'
  /** The platform takes no more from this donor for now. */
  | 'quota'
  | 'rate_limited'
  /** The platform already holds this config. */
  | 'duplicate'
  /** The platform read the config and refused it. */
  | 'rejected'
  | 'not_found'
  /** No answer, or a server error: whether a write landed is unknown. */
  | 'unreachable';

export class DonationError extends Error {
  constructor(
    readonly code: DonationErrorCode,
    /** `rate_limited`: how long the platform asked to wait. */
    readonly retryAfterMs?: number,
  ) {
    super(`donation platform: ${code}`);
    this.name = 'DonationError';
  }
}

export interface DonationSubmission {
  /** One share link, its name after the `#`. */
  link: string;
  /** The donor's channel or site, shown to the people who use the config. */
  adsUrl: string;
}

/** How the platform names a config it holds. */
export interface RemoteRef {
  id: string | null;
  hash: string | null;
}

export interface RemoteConfig extends RemoteRef {
  /** The name FCP gave it, read back from the link. */
  alias: string | null;
  active: boolean;
  healthPercent: number | null;
  deliveries: number | null;
  /** The platform has run its own test on it. */
  tested: boolean;
}

export interface DonationClient {
  /** Proves the token; what the account holds. */
  check(): Promise<{ total: number; active: number }>;
  create(s: DonationSubmission): Promise<RemoteRef>;
  update(ref: RemoteRef, s: DonationSubmission): Promise<RemoteRef>;
  /** Resolves for a config that is already gone. */
  remove(ref: RemoteRef): Promise<void>;
  list(): Promise<RemoteConfig[]>;
  findByAlias(alias: string): Promise<RemoteConfig | null>;
}

export interface DonationAdapter {
  /** The share-link schemes the platform takes, without `://`. */
  linkSchemes: readonly string[];
  /** Where its users are: addresses known blocked there are handed out last. */
  audienceCountries: readonly string[];
  client(token: string): DonationClient;
}
