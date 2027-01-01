/**
 * A `fetch` transport for the official `fastly` SDK.
 *
 * The SDK sends every request through `ApiClient.callApi`, which builds it with
 * superagent. superagent's browser build needs `XMLHttpRequest`, which the
 * Convex V8 isolate does not have, and its Node build needs Node's `http`. The
 * rest of the SDK (the generated `*Api` classes, `buildUrl`, `normalizeParams`,
 * `deserialize`) is plain JavaScript. Installing this function as the client's
 * own `callApi` keeps the whole SDK and swaps only the wire.
 *
 * It resolves and rejects with the shapes superagent produced, so ./sdk.ts reads
 * the same fields as before: `{ data, response: { status, body, text } }` on
 * success, `{ status, statusText, body, response, error }` for an HTTP error
 * (where an answer that is not JSON keeps its text as the body: superagent's
 * `{}` would lose the only explanation a gateway's refusal comes with),
 * `{ error: { name, code } }` for a network failure or timeout (`AbortError`).
 *
 * Two things superagent did not do: a redirect is refused (superagent followed
 * it, replaying `Fastly-Key` to wherever it pointed), and a body over
 * `MAX_RESPONSE_BYTES` is refused. Both reject with `FastlyTransportError`,
 * which ./sdk.ts turns into an `EdgeProviderError` carrying the step.
 *
 * Query strings and form bodies are encoded the way the Node build did
 * (superagent's `qs` for the query, Node's `querystring` for forms), without
 * importing either.
 */
import { readBoundedBody } from '../../../readBoundedBody';
import { MAX_RESPONSE_BYTES } from '../http';

/** A refusal the transport makes itself (no HTTP error from Fastly behind it). */
export class FastlyTransportError extends Error {
  constructor(
    readonly code: 'redirect_refused' | 'response_too_large',
    readonly status: number | undefined,
  ) {
    super(code);
    this.name = 'FastlyTransportError';
  }
}

/** The `ApiClient` members the transport uses (the SDK ships no typings for them). */
interface ApiClientInternals {
  timeout: number;
  cache: boolean;
  defaultHeaders: Record<string, string>;
  plugins: Array<(req: PluginRequest) => void> | null;
  authentications: Record<
    string,
    { type: string; in?: string; name?: string; apiKey?: string; apiKeyPrefix?: string }
  >;
  rateLimitRemaining?: number;
  rateLimitReset?: number;
  buildUrl(
    path: string,
    pathParams: Record<string, unknown>,
    allowReserved: string[] | undefined,
    apiBasePath: string | undefined,
  ): string;
  normalizeParams(params: Record<string, unknown>): Record<string, unknown>;
  jsonPreferredMime(types: string[]): string | null | undefined;
  deserialize(response: TransportResponse, returnType: unknown): unknown;
  callApi?: CallApi;
}

/** What a plugin may touch: the URL, and query params added before the SDK's own. */
export interface PluginRequest {
  url: string;
  query(params: Record<string, unknown>): PluginRequest;
}

/** The superagent response fields ./sdk.ts and the SDK read. */
export interface TransportResponse {
  status: number;
  statusText: string;
  body: unknown;
  text: string;
  headers: Record<string, string>;
  get(name: string): string | undefined;
}

type CallApi = (
  path: string,
  httpMethod: string,
  pathParams: Record<string, unknown>,
  pathParamsAllowReserved: string[] | undefined,
  queryParams: Record<string, unknown>,
  headerParams: Record<string, unknown>,
  formParams: Record<string, unknown>,
  bodyParam: unknown,
  authNames: string[],
  contentTypes: string[],
  accepts: string[],
  returnType: unknown,
  apiBasePath: string | undefined,
) => Promise<{ data: unknown; response: TransportResponse }>;

/** RFC 3986 escaping, as superagent's `qs` (format RFC3986) produced it. */
function rfc3986(s: string): string {
  return encodeURIComponent(s).replace(
    /[!'()*]/g,
    (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

/** `qs.stringify` with its defaults: nested arrays as `k[0]=…`, null/undefined dropped. */
export function encodeQuery(params: Record<string, unknown>): string {
  const out: string[] = [];
  for (const [k, v] of Object.entries(params)) {
    if (v === undefined || v === null) continue;
    if (Array.isArray(v)) {
      v.forEach((item, i) => out.push(`${rfc3986(`${k}[${i}]`)}=${rfc3986(String(item))}`));
    } else {
      out.push(`${rfc3986(k)}=${rfc3986(String(v))}`);
    }
  }
  return out.join('&');
}

/** Node's `querystring.stringify`: `encodeURIComponent`, arrays as repeated keys. */
export function encodeForm(params: Record<string, unknown>): string {
  const out: string[] = [];
  for (const [k, v] of Object.entries(params)) {
    const values = Array.isArray(v) ? v : [v];
    for (const item of values) {
      const s =
        item === undefined || item === null ? '' : typeof item === 'object' ? '' : String(item);
      out.push(`${encodeURIComponent(k)}=${encodeURIComponent(s)}`);
    }
  }
  return out.join('&');
}

function headerRecord(h: Headers): Record<string, string> {
  const out: Record<string, string> = {};
  h.forEach((value, key) => {
    out[key] = value;
  });
  return out;
}

/** An error answer's body: its JSON whatever content type it was sent under, else its text. */
function errorBodyOf(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return text;
  }
}

/** Install the transport on a client; `fetchImpl` is a test seam. */
export function useFetchTransport(client: unknown, fetchImpl?: typeof fetch): void {
  const c = client as ApiClientInternals;
  const doFetch: typeof fetch = fetchImpl ?? ((input, init) => fetch(input, init));
  const callApi: CallApi = async function callApi(
    path,
    httpMethod,
    pathParams,
    pathParamsAllowReserved,
    queryParams,
    headerParams,
    formParams,
    bodyParam,
    authNames,
    contentTypes,
    accepts,
    returnType,
    apiBasePath,
  ) {
    const method = httpMethod.toUpperCase();
    const qs: Record<string, unknown> = {};
    const req: PluginRequest = {
      url: c.buildUrl(path, pathParams, pathParamsAllowReserved, apiBasePath),
      query(params) {
        Object.assign(qs, params);
        return req;
      },
    };
    for (const plugin of c.plugins ?? []) plugin(req);

    const headers: Record<string, string> = {};
    for (const name of authNames) {
      const auth = c.authentications[name];
      if (!auth || auth.type !== 'apiKey' || !auth.apiKey || !auth.name) continue;
      const value = auth.apiKeyPrefix ? `${auth.apiKeyPrefix} ${auth.apiKey}` : auth.apiKey;
      if (auth.in === 'header') headers[auth.name] = value;
      else qs[auth.name] = value;
    }
    const query = { ...queryParams };
    if (method === 'GET' && c.cache === false) query._ = Date.now();
    Object.assign(qs, c.normalizeParams(query));
    for (const [k, v] of Object.entries({
      ...c.defaultHeaders,
      ...c.normalizeParams(headerParams),
    })) {
      if (v !== undefined && v !== null) headers[k] = String(v);
    }

    let body: string | undefined;
    const contentType = c.jsonPreferredMime(contentTypes);
    if (contentType === 'application/x-www-form-urlencoded') {
      headers['Content-Type'] = contentType;
      body = encodeForm(c.normalizeParams(formParams));
    } else if (contentType === 'multipart/form-data') {
      // No call FCP makes uploads a file; refuse rather than send something else.
      throw new Error('fastly transport: multipart/form-data is not supported');
    } else if (bodyParam !== null && bodyParam !== undefined) {
      headers['Content-Type'] = contentType ?? 'application/json';
      body = typeof bodyParam === 'string' ? bodyParam : JSON.stringify(bodyParam);
    } else if (contentType) {
      headers['Content-Type'] = contentType;
    }
    const accept = c.jsonPreferredMime(accepts);
    if (accept) headers.Accept = accept;

    const search = encodeQuery(qs);
    const url = search ? `${req.url}${req.url.includes('?') ? '&' : '?'}${search}` : req.url;

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), c.timeout);
    try {
      let res: Response;
      try {
        res = await doFetch(url, {
          method,
          headers,
          body,
          signal: controller.signal,
          redirect: 'manual',
        });
      } catch (err) {
        const e = err as { name?: unknown; code?: unknown; cause?: { code?: unknown } };
        throw { error: { name: e?.name, code: e?.code ?? e?.cause?.code } };
      }
      if (res.type === 'opaqueredirect' || (res.status >= 300 && res.status < 400)) {
        throw new FastlyTransportError('redirect_refused', res.status || undefined);
      }
      let text: string | null;
      try {
        text = await readBoundedBody(res, MAX_RESPONSE_BYTES);
      } catch (err) {
        const e = err as { name?: unknown };
        throw { error: { name: e?.name } };
      }
      if (text === null) throw new FastlyTransportError('response_too_large', res.status);
      const responseHeaders = headerRecord(res.headers);
      let parsed: unknown = {};
      if (text && /json/i.test(res.headers.get('content-type') ?? '')) {
        try {
          parsed = JSON.parse(text);
        } catch {
          parsed = {};
        }
      }
      const response: TransportResponse = {
        status: res.status,
        statusText: res.statusText,
        body: parsed,
        text,
        headers: responseHeaders,
        get: (name) => responseHeaders[name.toLowerCase()],
      };
      if (!res.ok) {
        throw {
          status: res.status,
          statusText: res.statusText,
          body: errorBodyOf(text),
          response,
          error: { status: res.status },
        };
      }
      const data = c.deserialize(response, returnType);
      if (method !== 'GET' && method !== 'HEAD') {
        const remaining = response.get('Fastly-RateLimit-Remaining');
        if (remaining !== undefined) c.rateLimitRemaining = Number(remaining);
        const reset = response.get('Fastly-RateLimit-Reset');
        if (reset !== undefined) c.rateLimitReset = Number(reset);
      }
      return { data, response };
    } finally {
      clearTimeout(timer);
    }
  };
  c.callApi = callApi;
}
