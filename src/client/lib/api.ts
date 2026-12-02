import type { z } from 'zod';
import { hasBodyField, routePolicy } from '../../shared/crypto/envelope';
import type { ApiError } from '../../shared/contracts/common';
import { augmentLoginBody, captureSessionToken, signedHeaders } from './pop';

/**
 * CDN-blinding sealing is OFF unless the server HPKE pin is baked at build
 * (the dark default). The whole hpke module - and its heavy @hpke/@noble crypto
 * - is therefore LAZY-IMPORTED only when enabled: in a dark build this is a
 * compile-time `false`, so the dynamic import (and the crypto chunk) is dropped
 * from the bundle entirely; in an enabled build it's a separate chunk fetched on
 * the first sealed request. (PoP signing stays static - it's a thin worker RPC.)
 */
const HPKE_ENABLED =
  !!import.meta.env.VITE_FS_SERVER_HPKE_PK && !!import.meta.env.VITE_FS_SERVER_HPKE_KID;
let _hpke: Promise<typeof import('./hpke')> | null = null;
const loadHpke = () => (_hpke ??= import('./hpke'));

/**
 * Coerce ANY error body into our `{ error: { code, message } }` envelope so
 * `err.payload.error.message` is always safe for consumers (P1-8). A non-JSON
 * body (a reverse-proxy 502 HTML page) or a bare upstream error otherwise leaves
 * `payload.error` undefined and throws inside the consumer's onError handler.
 */
type ErrorEnvelope = {
  error: { code: string; message: string; details?: Record<string, unknown> };
};
function toEnvelope(status: number, body: unknown): ErrorEnvelope {
  const e = (body as { error?: { code?: unknown; message?: unknown; details?: unknown } } | null)
    ?.error;
  if (e && typeof e.message === 'string') {
    const details =
      e.details && typeof e.details === 'object' && !Array.isArray(e.details)
        ? { details: e.details as Record<string, unknown> }
        : {};
    return {
      error: {
        code: typeof e.code === 'string' ? e.code : `http.${status}`,
        message: e.message,
        ...details,
      },
    };
  }
  return { error: { code: `http.${status}`, message: `Request failed (${status})` } };
}

class ApiCallError extends Error {
  readonly payload: ErrorEnvelope;
  constructor(
    public readonly status: number,
    payload: z.infer<typeof ApiError> | { error: { code: string; message: string } } | unknown,
  ) {
    const envelope = toEnvelope(status, payload);
    super(envelope.error.message);
    this.payload = envelope;
  }
}

async function request<S extends z.ZodTypeAny>(
  path: string,
  init: RequestInit | undefined,
  schema: S,
  retriedKeyChange = false,
): Promise<z.infer<S>> {
  const method = (init?.method ?? 'GET').toUpperCase();
  const bodyStr = typeof init?.body === 'string' ? init.body : undefined;

  // PoP (Phase 2): at login, mint/ensure the session signing key and fold its
  // public point into the body (it then gets sealed with the account number on
  // the login route). No-op for every other route.
  const outBodyStr = await augmentLoginBody(path, method, bodyStr);

  // CDN-blinding: seal the request body and/or set up to open a sealed response,
  // per the route policy. No-op (undefined) for non-sealed routes or when sealing
  // isn't baked in. Refuse fields that require sealing before signing or sending.
  const seal = HPKE_ENABLED
    ? await (await loadHpke()).prepareOutbound(path, method, outBodyStr)
    : undefined;

  if (seal?.policy.request !== 'seal') {
    const policy = routePolicy(path, method);
    if (
      (policy?.required && policy.request === 'seal') ||
      (policy?.requireSealWith &&
        outBodyStr &&
        hasBodyField(policy.requireSealWith, JSON.parse(outBodyStr)))
    ) {
      throw new ApiCallError(400, {
        error: {
          code: 'hpke.sealed_required',
          message: 'This action requires an HPKE-enabled web client.',
        },
      });
    }
  }

  const headers: Record<string, string> = {
    'content-type': 'application/json',
    ...(init?.headers as Record<string, string> | undefined),
  };
  let body: BodyInit | undefined = outBodyStr;
  let respEph: string | undefined;
  if (seal) {
    if (seal.body !== undefined) body = seal.body;
    if (seal.header) {
      headers[seal.header.name] = seal.header.value;
      // The reveal-leg ephemeral (GET routes) is bound into the PoP v2 signature.
      if (seal.header.name === 'x-fs-resp-eph') respEph = seal.header.value;
    }
  }

  // PoP (Phase 2): sign the EXACT wire body (post-seal) for authenticated routes.
  // Returns null pre-login (no session key) or for ineligible routes, so the
  // request then goes out unsigned. respEph binds the reveal-leg ephemeral (P3d).
  const popHeaders = await signedHeaders(
    path,
    method,
    typeof body === 'string' ? body : undefined,
    respEph,
  );
  if (popHeaders) Object.assign(headers, popHeaders);

  // P1-9: a network failure (offline / dropped connection) rejects fetch with a
  // TypeError. Surface it as a structured status-0 ApiCallError so consumers can
  // show an "offline" message instead of a raw "TypeError: Failed to fetch".
  let res: Response;
  try {
    res = await fetch(path, { credentials: 'include', method, headers, body });
  } catch {
    throw new ApiCallError(0, {
      error: { code: 'network.offline', message: 'Network request failed' },
    });
  }
  let json: unknown = await res.json().catch(() => ({}));
  if (!res.ok) {
    const error = new ApiCallError(res.status, json);
    if (
      res.status === 503 &&
      error.payload.error.code === 'hpke.key_unavailable' &&
      seal?.recipientKid
    ) {
      // The server refused before opening the body, so nothing happened yet:
      // drop the epoch and seal once more to a fresh one. Only once, since the
      // relay can alter error responses.
      (await loadHpke()).invalidateEpoch(seal.recipientKid);
      if (!retriedKeyChange) return request(path, init, schema, true);
    }
    throw error;
  }
  if (seal) json = await (await loadHpke()).openInbound(seal, path, method, json);
  // PoP sid-binding: a member login / account-create response carries the public
  // per-session token; persist it (no-op for every other route) before parsing.
  captureSessionToken(path, method, json);
  const parsed = schema.safeParse(json);
  if (!parsed.success) {
    // Field PATHS only, never values: enough to tell a contract drift from a
    // bad row, and safe to show an admin or paste into a bug report.
    const fields = responseShapeIssues(parsed.error.issues);
    console.error(`[api] ${method} ${path.split('?')[0]}: unexpected response shape (${fields})`);
    throw new ApiCallError(500, {
      error: { code: 'client.parse_error', message: `Invalid server response: ${fields}` },
    });
  }
  return parsed.data;
}

export const apiClient = {
  get: <S extends z.ZodTypeAny>(path: string, schema: S) =>
    request(path, { method: 'GET' }, schema),
  post: <S extends z.ZodTypeAny>(path: string, body: unknown, schema: S) =>
    request(path, { method: 'POST', body: JSON.stringify(body) }, schema),
  patch: <S extends z.ZodTypeAny>(path: string, body: unknown, schema: S) =>
    request(path, { method: 'PATCH', body: JSON.stringify(body) }, schema),
  put: <S extends z.ZodTypeAny>(path: string, body: unknown, schema: S) =>
    request(path, { method: 'PUT', body: JSON.stringify(body) }, schema),
  delete: <S extends z.ZodTypeAny>(path: string, schema: S) =>
    request(path, { method: 'DELETE' }, schema),
};

export { ApiCallError };

export function requiresMemberSignIn(error: unknown): boolean {
  return (
    error instanceof ApiCallError &&
    error.status === 401 &&
    error.payload.error.code === 'auth.reauthentication_required'
  );
}

/** Up to six `path (problem)` entries of a failed response parse; no values. */
export function responseShapeIssues(
  issues: ReadonlyArray<{ path: PropertyKey[]; code: string }>,
): string {
  const shown = issues
    .slice(0, 6)
    .map((i) => `${i.path.map(String).join('.') || '(root)'} (${i.code})`);
  const more = issues.length - shown.length;
  return `${shown.join(', ')}${more > 0 ? `, and ${more} more` : ''}`;
}
