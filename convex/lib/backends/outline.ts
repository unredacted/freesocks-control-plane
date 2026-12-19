/**
 * Outline Manager backend, ported from src/server/providers/outline/* into
 * config-based functions (V8 fetch). The DB-touching parts (server-pool
 * selection, key→server resolution, access-key-count bump) are NOT here; they
 * live in convex/outlineServers.ts as internal queries/mutations that the
 * dispatch action (convex/backends.ts) calls. These functions take a resolved
 * server config.
 *
 * `apiUrl` carries the Outline Manager secret path segment; treat as a
 * credential: never logged, never put in an error.
 */
import { z } from 'zod';
import { lazy } from '../lazy';
import { fetchBackendProbe } from '../urlSafety';
import {
  BACKEND_API_MAX_BYTES,
  BackendBodyTooLarge,
  backendFetch,
  backendText,
} from './backendFetch';
import type { IssuedUser, SubscriptionContent, UpdateUserPatch, UserState } from './types';

export interface OutlineServerConfig {
  apiUrl: string;
  websocketEnabled?: boolean;
  websocketDomain?: string | null;
  timeoutMs?: number;
}

const OutlineAccessKey = lazy(() =>
  z
    .object({
      id: z.string(),
      name: z.string().nullable().optional(),
      // Optional: a WSS / dynamic-config (ssconf://) key may not carry an inline
      // ss:// accessUrl, so requiring it would fail the parse before issuance
      // (Bug 15). Readers that need a URL guard for its absence.
      accessUrl: z.string().optional(),
      dataLimit: z.object({ bytes: z.number().int().nonnegative() }).optional(),
    })
    .passthrough(),
);
type OutlineAccessKey = z.infer<ReturnType<typeof OutlineAccessKey>>;

const OutlineTransferMetrics = lazy(() =>
  z.object({
    bytesTransferredByUserId: z.record(z.string(), z.number().nonnegative()),
  }),
);

class OutlineApiError extends Error {
  meta: { status?: number; path?: string };
  constructor(message: string, meta: { status?: number; path?: string } = {}) {
    super(message);
    this.name = 'OutlineApiError';
    this.meta = meta;
  }
}

async function call<T>(
  cfg: OutlineServerConfig,
  args: {
    method: 'GET' | 'POST' | 'PUT' | 'DELETE';
    path: string;
    body?: unknown;
    schema: z.ZodType<T>;
  },
  request: typeof fetchBackendProbe = backendFetch,
): Promise<T> {
  // apiUrl already includes the secret path segment; append to its trailing slash.
  const base = cfg.apiUrl.endsWith('/') ? cfg.apiUrl : `${cfg.apiUrl}/`;
  const url = new URL(args.path.replace(/^\//, ''), base).toString();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), cfg.timeoutMs ?? 8000);
  try {
    const res = await request(url, {
      method: args.method,
      headers: { 'content-type': 'application/json', accept: 'application/json' },
      body: args.body !== undefined ? JSON.stringify(args.body) : undefined,
      signal: controller.signal,
    });
    if (!res.ok) {
      // NEVER include the url/apiUrl in the error, only the path + status.
      throw new OutlineApiError(`Outline ${res.status} on ${args.path}`, {
        status: res.status,
        path: args.path,
      });
    }
    if (res.status === 204) return args.schema.parse(undefined);
    let json: unknown = undefined;
    try {
      json = JSON.parse(await backendText(res, BACKEND_API_MAX_BYTES));
    } catch (err) {
      if (err instanceof BackendBodyTooLarge)
        throw new OutlineApiError(`Outline oversized body on ${args.path}`, { path: args.path });
      json = undefined;
    }
    const parsed = args.schema.safeParse(json);
    if (!parsed.success) throw new OutlineApiError('Outline schema mismatch', { path: args.path });
    return parsed.data;
  } finally {
    clearTimeout(timer);
  }
}

async function setDataLimit(
  cfg: OutlineServerConfig,
  id: string,
  bytes: number | null,
): Promise<void> {
  if (bytes === null) {
    await call(cfg, {
      method: 'DELETE',
      path: `/access-keys/${encodeURIComponent(id)}/data-limit`,
      schema: z.unknown(),
    });
    return;
  }
  await call(cfg, {
    method: 'PUT',
    path: `/access-keys/${encodeURIComponent(id)}/data-limit`,
    body: { limit: { bytes } },
    schema: z.unknown(),
  });
}

/** Create a key (+ apply a data limit if the tier sets one). Returns the access key. */
export async function outlineIssue(
  cfg: OutlineServerConfig,
  spec: { username: string; trafficLimitBytes: number | null },
): Promise<IssuedUser> {
  const body: Record<string, unknown> = {};
  if (spec.username) body.name = spec.username;
  if (cfg.websocketEnabled) {
    body.websocket = {
      enabled: true,
      tcpPath: '/tcp',
      udpPath: '/udp',
      domain: cfg.websocketDomain ?? '',
      tls: true,
    };
  }
  const key = await call(cfg, {
    method: 'POST',
    path: '/access-keys',
    body: Object.keys(body).length > 0 ? body : undefined,
    schema: OutlineAccessKey(),
  });
  if (spec.trafficLimitBytes !== null && spec.trafficLimitBytes > 0) {
    // A failed limit must NOT issue an unlimited key. The issuance saga never
    // sees the key id while `issue` is in flight, so it CANNOT compensate —
    // self-delete the just-created key here, then throw.
    try {
      await setDataLimit(cfg, key.id, spec.trafficLimitBytes);
    } catch (err) {
      await outlineDelete(cfg, key.id).catch(() => {
        console.warn('[outline] self-delete failed after setDataLimit failure — orphan key');
      });
      throw new OutlineApiError(
        `Outline setDataLimit failed after key creation: ${err instanceof Error ? err.message : 'unknown'}`,
        { path: '/access-keys/:id/data-limit' },
      );
    }
  }
  if (!key.accessUrl) {
    // WSS / dynamic-config (ssconf://) keys carry no inline ss:// accessUrl;
    // deriving the URL from the fork's WSS response isn't implemented yet
    // (Bug 15). Fail clearly rather than issuing a key with an empty URL —
    // self-deleting first (same saga-blindness as above).
    await outlineDelete(cfg, key.id).catch(() => {
      console.warn('[outline] self-delete failed after missing-accessUrl rejection — orphan key');
    });
    throw new OutlineApiError(
      'Outline key has no accessUrl; WSS/dynamic-config issuance is not supported yet',
      { path: '/access-keys' },
    );
  }
  return {
    backendUserId: key.id,
    backendShortId: key.id, // Outline has no separate short form.
    subscriptionUrl: key.accessUrl,
    raw: key,
  };
}

/**
 * Connectivity + auth probe for the healthcheck cron. Lists access keys (the
 * cheapest authenticated endpoint) and returns the live key count. Throws on
 * any failure: the cron treats a throw as "unhealthy". The `call` helper
 * scrubs the secret apiUrl from errors.
 */
const OutlineAccessKeyList = lazy(() =>
  z.object({ accessKeys: z.array(z.unknown()) }).passthrough(),
);
export async function outlineHealth(
  cfg: OutlineServerConfig,
  request: typeof fetchBackendProbe = backendFetch,
): Promise<{ keyCount: number }> {
  const list = await call(
    cfg,
    { method: 'GET', path: '/access-keys', schema: OutlineAccessKeyList() },
    request,
  );
  return { keyCount: list.accessKeys.length };
}

/**
 * Pre-save connectivity check for the admin test-connection button. Lists access
 * keys (cheapest authed call); surfaces the HTTP status but never the secret
 * apiUrl (call() + OutlineApiError already scrub it to status + path).
 */
export async function outlineTestConnection(
  cfg: OutlineServerConfig,
): Promise<{ ok: true; keyCount: number } | { ok: false; error: string }> {
  try {
    const { keyCount } = await outlineHealth(cfg, fetchBackendProbe);
    return { ok: true, keyCount };
  } catch (err) {
    if (err instanceof Error && err.name === 'AbortError')
      return { ok: false, error: 'Connection timed out' };
    const status = (err as { meta?: { status?: number } }).meta?.status;
    return { ok: false, error: status ? `Outline returned HTTP ${status}` : 'Connection failed' };
  }
}

export async function outlineGetState(
  cfg: OutlineServerConfig,
  backendUserId: string,
): Promise<UserState> {
  const key = await call(cfg, {
    method: 'GET',
    path: `/access-keys/${encodeURIComponent(backendUserId)}`,
    schema: OutlineAccessKey(),
  });
  let usedTrafficBytes = 0;
  try {
    const metrics = await call(cfg, {
      method: 'GET',
      path: '/metrics/transfer',
      schema: OutlineTransferMetrics(),
    });
    usedTrafficBytes = metrics.bytesTransferredByUserId[backendUserId] ?? 0;
  } catch {
    /* metrics best-effort */
  }
  return {
    trafficLimitBytes: key.dataLimit?.bytes ?? null,
    usedTrafficBytes,
    expireAt: null, // Outline has no per-key expiry; enforced by the local state machine.
    status: 'active', // Outline exposes no status enum; existing key = active.
    devices: [],
  };
}

export async function outlineUpdate(
  cfg: OutlineServerConfig,
  backendUserId: string,
  patch: UpdateUserPatch,
): Promise<void> {
  if (patch.trafficLimitBytes !== undefined)
    await setDataLimit(cfg, backendUserId, patch.trafficLimitBytes);
  // hwid / strategy / mode group / tag / description / expireAt: not applicable to Outline.
  // Status changes go through outlineSetStatus (the setStatus provider op).
}

/**
 * Outline has no native enable/disable, so the soft cutoff is a 0-byte data
 * limit (disable) vs clearing the limit (enable); a hard cutoff uses delete.
 */
export async function outlineSetStatus(
  cfg: OutlineServerConfig,
  backendUserId: string,
  active: boolean,
): Promise<void> {
  await setDataLimit(cfg, backendUserId, active ? null : 0);
}

export async function outlineDelete(
  cfg: OutlineServerConfig,
  backendUserId: string,
): Promise<void> {
  try {
    await call(cfg, {
      method: 'DELETE',
      path: `/access-keys/${encodeURIComponent(backendUserId)}`,
      schema: z.unknown(),
    });
  } catch (err) {
    // Idempotent delete: an already-absent key (404) is success, so the teardown
    // sweep can safely retry after a partial run.
    if (
      err instanceof OutlineApiError &&
      (err as { meta?: { status?: number } }).meta?.status === 404
    )
      return;
    throw err;
  }
}

export async function outlineFetchContent(
  cfg: OutlineServerConfig,
  backendUserId: string,
): Promise<SubscriptionContent> {
  const key = await call(cfg, {
    method: 'GET',
    path: `/access-keys/${encodeURIComponent(backendUserId)}`,
    schema: OutlineAccessKey(),
  });
  // An Outline key IS its content: the ss:// URL is everything the client needs.
  // Returned as text so the S3 mirror flow has something to upload.
  if (!key.accessUrl) {
    throw new OutlineApiError('Outline key has no accessUrl to mirror (WSS not supported yet)', {
      path: '/access-keys',
    });
  }
  return { content: `${key.accessUrl}\n`, contentType: 'text/plain' };
}
