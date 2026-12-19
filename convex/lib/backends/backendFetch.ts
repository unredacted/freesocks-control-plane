/**
 * The one way FCP talks to a backend (panel API, its subscription URL, an
 * Outline management API): redirects are never followed and bodies are capped.
 *
 * A followed redirect would let whoever answers at a backend's address send
 * FCP anywhere it can reach (a metadata endpoint, a stack peer, a tailnet
 * service): the panel bearer token would go along on API calls, and a
 * subscription body fetched that way can reach a member unchanged. A 3xx is
 * therefore an error like any other non-2xx. An answer over the cap is refused
 * rather than buffered.
 */
import { readBoundedBody } from '../readBoundedBody';

/** A panel or Outline API answer. Big lists stay far below this; the function return cap is 16 MiB. */
export const BACKEND_API_MAX_BYTES = 12 * 1024 * 1024;
/** A subscription body for one key. */
export const SUBSCRIPTION_MAX_BYTES = 8 * 1024 * 1024;
/** What an error path reads of a body (only a short slice is ever kept). */
export const ERROR_BODY_MAX_BYTES = 64 * 1024;

/** `fetch` that never follows a redirect (a 3xx comes back as the answer). */
export function backendFetch(url: string, init: RequestInit = {}): Promise<Response> {
  return fetch(url, { ...init, redirect: 'manual' });
}

export class BackendBodyTooLarge extends Error {
  constructor(readonly limit: number) {
    super(`backend answer over ${limit} bytes`);
    this.name = 'BackendBodyTooLarge';
  }
}

/** The body as text, or `BackendBodyTooLarge` past `limit` bytes. */
export async function backendText(res: Response, limit: number): Promise<string> {
  const text = await readBoundedBody(res, limit);
  if (text === null) throw new BackendBodyTooLarge(limit);
  return text;
}
