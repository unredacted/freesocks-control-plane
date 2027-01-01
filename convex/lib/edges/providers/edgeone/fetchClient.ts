/**
 * The EdgeOne API over `fetch`: the 11 calls ./sdk.ts makes, signed with TC3.
 *
 * Tencent's SDK (`tencentcloud-sdk-nodejs-common`) loads `node-fetch`,
 * `https-proxy-agent`, Node's `crypto`, `readline` and `form-data` when it is
 * imported, and its client has no hook to swap the transport, so it cannot run
 * in the Convex V8 isolate. Its generated client methods are one line each
 * (`this.request('Action', req)`), so what is replaced here is only the request:
 * a TC3-HMAC-SHA256 signature on Web Crypto and one JSON POST. The request and
 * response TYPES still come from the SDK (`import type`, nothing bundled).
 *
 * It matches the SDK's wire and errors, so ./sdk.ts reads the same fields:
 *  - POST `<protocol><host>/`, `Content-Type: application/json`, the body with
 *    null fields dropped, `X-TC-Action` / `-Timestamp` / `-Version` /
 *    `-Language` (and `-Token` for a session), signed over `content-type;host`
 *    with the service named by the host's first label, as the SDK signs;
 *  - a non-200 answer rejects with `{ httpCode, message }`, an API error with
 *    `{ code, message, requestId }`, a timeout with `{ name: 'AbortError' }`.
 * Unlike the SDK's node-fetch, a redirect is not followed (it rejects as a
 * non-200), and a body over `MAX_RESPONSE_BYTES` is refused.
 */
import { readBoundedBody } from '../../../readBoundedBody';
import { MAX_RESPONSE_BYTES } from '../http';
import type { EdgeOneConfig } from '../types';
import type { EdgeOneSdkClient } from './sdk';

/** The API version every call is made against (the SDK's `v20220901` client). */
export const EDGEONE_API_VERSION = '2022-09-01';

const enc = new TextEncoder();

function hex(bytes: ArrayBuffer): string {
  return [...new Uint8Array(bytes)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

async function sha256Hex(message: string): Promise<string> {
  return hex(await crypto.subtle.digest('SHA-256', enc.encode(message)));
}

async function hmac(key: BufferSource, message: string): Promise<ArrayBuffer> {
  const k = await crypto.subtle.importKey('raw', key, { name: 'HMAC', hash: 'SHA-256' }, false, [
    'sign',
  ]);
  return crypto.subtle.sign('HMAC', k, enc.encode(message));
}

/** `YYYY-MM-DD` of a Unix timestamp, in UTC (the signature's credential date). */
function utcDate(timestamp: number): string {
  return new Date(timestamp * 1000).toISOString().slice(0, 10);
}

/**
 * The `Authorization` header for one POST, as the SDK's `Sign.sign3` builds it
 * (path `/`, no query, signed headers `content-type;host`).
 */
export async function tc3Authorization(a: {
  secretId: string;
  secretKey: string;
  host: string;
  service: string;
  timestamp: number;
  payload: string;
  contentType: string;
}): Promise<string> {
  const hostname = a.host.replace(/:\d+$/, '');
  const signedHeaders = 'content-type;host';
  const canonicalRequest = [
    'POST',
    '/',
    '',
    `content-type:${a.contentType}\nhost:${hostname}\n`,
    signedHeaders,
    await sha256Hex(a.payload),
  ].join('\n');
  const date = utcDate(a.timestamp);
  const scope = `${date}/${a.service}/tc3_request`;
  const stringToSign = [
    'TC3-HMAC-SHA256',
    String(a.timestamp),
    scope,
    await sha256Hex(canonicalRequest),
  ].join('\n');
  const kDate = await hmac(enc.encode(`TC3${a.secretKey}`), date);
  const kService = await hmac(kDate, a.service);
  const kSigning = await hmac(kService, 'tc3_request');
  const signature = hex(await hmac(kSigning, stringToSign));
  return `TC3-HMAC-SHA256 Credential=${a.secretId}/${scope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;
}

/** The SDK drops null fields (deep) before it signs and sends. */
function dropNulls(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(dropNulls);
  if (v && typeof v === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, x] of Object.entries(v)) if (x !== null) out[k] = dropNulls(x);
    return out;
  }
  return v;
}

export interface EdgeOneFetchOptions {
  /** `teo.intl.tencentcloudapi.com`, or a test recorder's `127.0.0.1:<port>`. */
  host: string;
  /** `https://` (always, outside tests). */
  protocol: string;
  timeoutMs: number;
  language?: string;
  fetchImpl?: typeof fetch;
  /** Test seam for the signature timestamp. */
  now?: () => number;
}

/** A client with the SDK client's calls, over `fetch`. */
export function edgeOneFetchClient(cfg: EdgeOneConfig, o: EdgeOneFetchOptions): EdgeOneSdkClient {
  const doFetch: typeof fetch = o.fetchImpl ?? ((input, init) => fetch(input, init));
  const service = o.host.split('.')[0];
  const contentType = 'application/json';

  async function request(action: string, params: unknown): Promise<never> {
    const payload = JSON.stringify(dropNulls(params ?? {}));
    const timestamp = Math.floor((o.now?.() ?? Date.now()) / 1000);
    const headers: Record<string, string> = {
      'Content-Type': contentType,
      'X-TC-Action': action,
      'X-TC-Timestamp': String(timestamp),
      'X-TC-Version': EDGEONE_API_VERSION,
      ...(o.language ? { 'X-TC-Language': o.language } : {}),
      ...(cfg.sessionToken ? { 'X-TC-Token': cfg.sessionToken } : {}),
      Authorization: await tc3Authorization({
        secretId: cfg.secretId,
        secretKey: cfg.secretKey,
        host: o.host,
        service,
        timestamp,
        payload,
        contentType,
      }),
    };
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), o.timeoutMs);
    try {
      let res: Response;
      try {
        res = await doFetch(`${o.protocol}${o.host}/`, {
          method: 'POST',
          headers,
          body: payload,
          signal: controller.signal,
          redirect: 'manual',
        });
      } catch (err) {
        const name = (err as { name?: unknown })?.name;
        // Never the URL or the cause: only whether it was a timeout.
        throw name === 'AbortError'
          ? { name: 'AbortError', message: 'aborted' }
          : { message: 'network error' };
      }
      if (res.status !== 200) {
        // What the gateway said is the only explanation there is (HTTP/2 has no status text).
        const said = await readBoundedBody(res, MAX_RESPONSE_BYTES).catch(() => null);
        throw { httpCode: res.status, message: said || res.statusText };
      }
      let text: string | null;
      try {
        text = await readBoundedBody(res, MAX_RESPONSE_BYTES);
      } catch (err) {
        const name = (err as { name?: unknown })?.name;
        throw name === 'AbortError'
          ? { name: 'AbortError', message: 'aborted' }
          : { message: 'network error' };
      }
      if (text === null) throw { message: 'response too large' };
      let data: { Response?: Record<string, unknown> & { Error?: Record<string, unknown> } };
      try {
        data = JSON.parse(text);
      } catch {
        throw { message: 'unreadable response' };
      }
      const response = data?.Response;
      if (!response || typeof response !== 'object') throw { message: 'unreadable response' };
      if (response.Error) {
        throw {
          code: response.Error.Code,
          message: response.Error.Message,
          requestId: response.RequestId,
        };
      }
      return response as never;
    } finally {
      clearTimeout(timer);
    }
  }

  return {
    DescribeZones: (req) => request('DescribeZones', req),
    DescribeL7AccSetting: (req) => request('DescribeL7AccSetting', req),
    DescribeAccelerationDomains: (req) => request('DescribeAccelerationDomains', req),
    CreateAccelerationDomain: (req) => request('CreateAccelerationDomain', req),
    ModifyAccelerationDomainStatuses: (req) => request('ModifyAccelerationDomainStatuses', req),
    DeleteAccelerationDomains: (req) => request('DeleteAccelerationDomains', req),
    ModifyHostsCertificate: (req) => request('ModifyHostsCertificate', req),
    DescribeDnsRecords: (req) => request('DescribeDnsRecords', req),
    CreateDnsRecord: (req) => request('CreateDnsRecord', req),
    ModifyDnsRecordsStatus: (req) => request('ModifyDnsRecordsStatus', req),
    DeleteDnsRecords: (req) => request('DeleteDnsRecords', req),
  } as EdgeOneSdkClient;
}
