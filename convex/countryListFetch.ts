'use node';
/**
 * The Node half of country-list ingest: the download alone. `pinnedFetch`
 * resolves the host once, refuses any private answer and connects to the
 * address it checked, which needs Node's DNS and HTTPS. Everything after the
 * download (parsing, hashing, staging) runs in the V8 isolate, in
 * countryListOps.ts. FCP's own code only, no npm packages.
 */
import { v } from 'convex/values';
import { internalAction } from './_generated/server';
import { DEFAULT_DEPS, pinnedFetch, type PinnedFetchResult } from './lib/edges/lists/pinnedFetch';

export const download = internalAction({
  args: {
    url: v.string(),
    etag: v.optional(v.string()),
    lastModified: v.optional(v.string()),
    maxBytes: v.number(),
    timeoutMs: v.number(),
  },
  handler: (_ctx, a): Promise<PinnedFetchResult> =>
    pinnedFetch(
      a.url,
      {
        etag: a.etag ?? null,
        lastModified: a.lastModified ?? null,
        maxBytes: a.maxBytes,
        timeoutMs: a.timeoutMs,
      },
      DEFAULT_DEPS,
    ),
});
