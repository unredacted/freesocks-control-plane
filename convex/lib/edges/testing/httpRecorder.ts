'use node';
/**
 * Test helper: an in-process HTTP server that RECORDS every request and answers
 * from a routing function. Not a test file itself.
 *
 * Why a real socket rather than a `fetch` stub: the Fastly and EdgeOne clients
 * are observed on the wire as an HTTP server sees them (paths, query
 * serialization, form vs JSON bodies, headers), not as a hand-written mock
 * agrees to pretend. They send through `fetch`; hand them `recorder.fetch`,
 * which reaches this server over a real socket, through their test seam.
 *
 * `Reply.abort` destroys the connection without answering: that is how a lost
 * response / transport failure is simulated for an SDK with no retry, so a test
 * can prove exactly ONE request was made.
 *
 * Requires the node environment (`// @vitest-environment node`).
 */
import { createServer, request as httpRequest, type Server } from 'node:http';

export interface RecordedCall {
  method: string;
  path: string;
  /** Parsed query string; repeated keys keep the last value. */
  query: Record<string, string>;
  headers: Record<string, string | undefined>;
  /** JSON object, form fields as an object, or the raw string. */
  body: unknown;
  rawBody: string;
}

export interface RecorderReply {
  status: number;
  body?: unknown;
  /** A body sent as it is (an XML answer), instead of `body` as JSON. */
  raw?: string;
  /** Extra response headers (an `ETag`). */
  headers?: Record<string, string>;
  contentType?: string;
  /** Destroy the socket instead of answering (a transport failure). */
  abort?: boolean;
}

export type RecorderRoute = (call: RecordedCall, index: number) => RecorderReply;

export interface HttpRecorder {
  calls: RecordedCall[];
  /** `http://127.0.0.1:<port>`: the base path an SDK is pointed at. */
  base: string;
  /**
   * A `fetch` that sends to this recorder over a real socket (Node `http`), for
   * code that talks through `fetch`: the suite's global `fetch` refuses the
   * network, so pass this one in through the code's own test seam.
   */
  fetch: typeof fetch;
  /** Swap the routing function (e.g. for a second phase of one test). */
  route: (next: RecorderRoute) => void;
  close: () => Promise<void>;
}

function parseBody(raw: string, contentType: string): unknown {
  if (raw.length === 0) return undefined;
  if (contentType.includes('json')) {
    try {
      return JSON.parse(raw);
    } catch {
      return raw;
    }
  }
  if (contentType.includes('x-www-form-urlencoded'))
    return Object.fromEntries(new URLSearchParams(raw).entries());
  return raw;
}

/** Start the recorder on an ephemeral port. Always `close()` it in an afterEach. */
export async function startHttpRecorder(initial: RecorderRoute): Promise<HttpRecorder> {
  const calls: RecordedCall[] = [];
  let current = initial;
  const server: Server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8');
      // The host is irrelevant: only the path and the query are recorded.
      const url = new URL(req.url ?? '/', 'http://recorder.invalid');
      const query: Record<string, string> = {};
      url.searchParams.forEach((v, k) => (query[k] = v));
      const call: RecordedCall = {
        method: req.method ?? 'GET',
        path: url.pathname,
        query,
        headers: req.headers as Record<string, string | undefined>,
        body: parseBody(raw, String(req.headers['content-type'] ?? '')),
        rawBody: raw,
      };
      calls.push(call);
      const reply = current(call, calls.length - 1);
      if (reply.abort) {
        res.destroy();
        return;
      }
      const payload =
        reply.raw !== undefined
          ? reply.raw
          : reply.body === undefined
            ? ''
            : JSON.stringify(reply.body);
      res.writeHead(reply.status, {
        'content-type': reply.contentType ?? 'application/json',
        'content-length': Buffer.byteLength(payload),
        ...(reply.headers ?? {}),
      });
      res.end(payload);
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  const port = typeof addr === 'object' && addr ? addr.port : 0;
  const recorderFetch = ((input: RequestInfo | URL, init?: RequestInit) =>
    new Promise<Response>((resolve, reject) => {
      const url = new URL(input instanceof Request ? input.url : String(input));
      const headers: Record<string, string> = {};
      new Headers(init?.headers).forEach((v, k) => (headers[k] = v));
      const body = typeof init?.body === 'string' ? init.body : undefined;
      if (body !== undefined) headers['content-length'] = String(Buffer.byteLength(body));
      const req = httpRequest(
        {
          host: url.hostname,
          port: url.port,
          path: url.pathname + url.search,
          method: init?.method ?? 'GET',
          headers,
          signal: init?.signal ?? undefined,
        },
        (res) => {
          const chunks: Buffer[] = [];
          res.on('data', (c: Buffer) => chunks.push(c));
          res.on('error', reject);
          res.on('end', () => {
            const out = new Headers();
            for (const [k, v] of Object.entries(res.headers)) {
              if (v !== undefined) out.set(k, Array.isArray(v) ? v.join(', ') : v);
            }
            const status = res.statusCode ?? 0;
            resolve(
              new Response(status === 204 || status === 304 ? null : Buffer.concat(chunks), {
                status,
                statusText: res.statusMessage,
                headers: out,
              }),
            );
          });
        },
      );
      req.on('error', (err) => {
        // As fetch does: an abort stays an AbortError, anything else is a TypeError.
        if (err.name === 'AbortError') reject(err);
        else reject(Object.assign(new TypeError('fetch failed'), { cause: err }));
      });
      if (body !== undefined) req.write(body);
      req.end();
    })) as typeof fetch;
  return {
    calls,
    base: `http://127.0.0.1:${port}`,
    fetch: recorderFetch,
    route: (next) => {
      current = next;
    },
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}
