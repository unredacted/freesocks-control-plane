/**
 * Where `GET /api/v1/sub/<subToken>` finds its token.
 *
 * Convex names an HTTP action's log lines after the RAW request path: every
 * console line, and the "Client disconnected" line it writes when a client hangs
 * up before the function ends. With the token in the path, the member's bearer
 * token would sit in the function log (dashboard, `convex logs`, any log stream).
 * So the Caddyfile moves it: the token travels in {@link SUB_TOKEN_HEADER} and
 * the backend sees the placeholder path `/api/v1/sub/-` (docs/privacy.md §4).
 * Apps keep requesting the same URL.
 *
 * The header is no privilege: it carries exactly what the path did, and Caddy
 * drops a client-sent copy before setting its own. Without Caddy in front (a
 * local `convex dev`), the token is still read from the path.
 */
export const SUB_TOKEN_HEADER = 'x-fcp-sub-token';

/** The path segment Caddy puts in place of the token. */
export const SUB_TOKEN_PLACEHOLDER = '-';

/** Longer than any token FCP issues (32 hex characters); a bound, not a format check. */
const MAX_TOKEN_LENGTH = 256;

/** The token a subscription request names, or '' when it names none. */
export function subTokenOf(req: Request): string {
  const fromHeader = (req.headers.get(SUB_TOKEN_HEADER) ?? '').trim();
  if (fromHeader) return fromHeader.length <= MAX_TOKEN_LENGTH ? fromHeader : '';
  const parts = new URL(req.url).pathname.split('/').filter(Boolean);
  const last = parts[parts.length - 1] ?? '';
  // `/api/v1/sub/` itself, or the placeholder that lost its header.
  if (last === 'sub' || last === SUB_TOKEN_PLACEHOLDER) return '';
  return last.length <= MAX_TOKEN_LENGTH ? last : '';
}
