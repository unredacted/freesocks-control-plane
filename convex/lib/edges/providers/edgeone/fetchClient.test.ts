// @vitest-environment node
/**
 * The `fetch` EdgeOne client against Tencent's own SDK: the signature must be
 * byte-identical to the SDK's `Sign.sign3` for the same request (node
 * environment: the SDK signer uses Node's `crypto`), and errors keep the
 * shapes ./sdk.ts maps.
 */
import Sign from 'tencentcloud-sdk-nodejs-common/tencentcloud/common/sign';
import { afterEach, describe, expect, test, vi } from 'vitest';
import { EDGEONE_API_VERSION, edgeOneFetchClient, tc3Authorization } from './fetchClient';
import type { EdgeOneConfig } from '../types';

const cfg: EdgeOneConfig = {
  type: 'edgeone',
  secretId: 'AKIDEXAMPLEEXAMPLEEXAMPLE',
  secretKey: 'SECRET_EDGEONE_KEY',
} as EdgeOneConfig;

afterEach(() => vi.restoreAllMocks());

describe('TC3 signature', () => {
  const cases = [
    { host: 'teo.intl.tencentcloudapi.com', ts: 1766016000, body: { ZoneId: 'zone-1' } },
    {
      host: 'teo.tencentcloudapi.com',
      ts: 1551113065,
      body: { Limit: 100, Filters: [{ Name: 'name', Values: ['未命名'], Fuzzy: true }] },
    },
    { host: '127.0.0.1:61234', ts: 1700000000, body: {} },
  ];
  test.each(cases)('matches the SDK signer for $host', async ({ host, ts, body }) => {
    const ours = await tc3Authorization({
      secretId: cfg.secretId,
      secretKey: cfg.secretKey,
      host,
      service: host.split('.')[0],
      timestamp: ts,
      payload: JSON.stringify(body),
      contentType: 'application/json',
    });
    const sdk = Sign.sign3({
      method: 'POST',
      url: `https://${host}/`,
      payload: body,
      timestamp: ts,
      service: host.split('.')[0],
      secretId: cfg.secretId,
      secretKey: cfg.secretKey,
      multipart: false,
      boundary: '',
      headers: { 'Content-Type': 'application/json' },
    });
    expect(ours).toBe(sdk);
  });
});

function client(fetchImpl: typeof fetch, extra: Partial<EdgeOneConfig> = {}) {
  return edgeOneFetchClient(
    { ...cfg, ...extra },
    {
      host: 'teo.intl.tencentcloudapi.com',
      protocol: 'https://',
      timeoutMs: 1000,
      language: 'en-US',
      fetchImpl,
      now: () => 1766016000_000,
    },
  );
}

describe('the request', () => {
  test('one signed JSON POST with the SDK headers; null fields dropped', async () => {
    const seen: Array<{ url: string; init: RequestInit }> = [];
    const f = (async (url: string, init: RequestInit) => {
      seen.push({ url, init });
      return new Response(
        JSON.stringify({ Response: { Zones: [], TotalCount: 0, RequestId: 'r' } }),
        {
          status: 200,
          headers: { 'content-type': 'application/json' },
        },
      );
    }) as unknown as typeof fetch;
    const out = await client(f, {
      sessionToken: 'STS_TOKEN',
    } as Partial<EdgeOneConfig>).DescribeZones({ Offset: 0, Limit: 100, Filters: null } as never);
    expect(out).toMatchObject({ TotalCount: 0 });
    expect(seen).toHaveLength(1);
    const { url, init } = seen[0];
    expect(url).toBe('https://teo.intl.tencentcloudapi.com/');
    expect(init.method).toBe('POST');
    expect(init.redirect).toBe('manual');
    expect(init.body).toBe('{"Offset":0,"Limit":100}');
    const h = init.headers as Record<string, string>;
    expect(h).toMatchObject({
      'Content-Type': 'application/json',
      'X-TC-Action': 'DescribeZones',
      'X-TC-Timestamp': '1766016000',
      'X-TC-Version': EDGEONE_API_VERSION,
      'X-TC-Language': 'en-US',
      'X-TC-Token': 'STS_TOKEN',
    });
    expect(h.Authorization).toMatch(
      /^TC3-HMAC-SHA256 Credential=AKIDEXAMPLEEXAMPLEEXAMPLE\/2025-12-18\/teo\/tc3_request, SignedHeaders=content-type;host, Signature=[0-9a-f]{64}$/,
    );
  });

  test('an API error keeps Tencent code, message and request id', async () => {
    const f = (async () =>
      new Response(
        JSON.stringify({
          Response: {
            Error: { Code: 'AuthFailure.SignatureFailure', Message: 'bad' },
            RequestId: 'r1',
          },
        }),
        { status: 200 },
      )) as unknown as typeof fetch;
    await expect(client(f).DescribeZones({} as never)).rejects.toEqual({
      code: 'AuthFailure.SignatureFailure',
      message: 'bad',
      requestId: 'r1',
    });
  });

  test('a non-200 keeps what the gateway said', async () => {
    const f = (async () =>
      new Response('blocked by policy', { status: 403 })) as unknown as typeof fetch;
    await expect(client(f).DescribeZones({} as never)).rejects.toMatchObject({
      httpCode: 403,
      message: 'blocked by policy',
    });
  });

  test('a redirect is not followed: it rejects as a non-200, after one request', async () => {
    let calls = 0;
    const f = (async () => {
      calls++;
      return new Response(null, {
        status: 302,
        headers: { location: 'https://elsewhere.example/' },
      });
    }) as unknown as typeof fetch;
    await expect(client(f).DescribeZones({} as never)).rejects.toMatchObject({ httpCode: 302 });
    expect(calls).toBe(1);
  });

  test('a network failure says nothing about the URL; a timeout is an AbortError', async () => {
    const down = (async () => {
      throw new TypeError('fetch failed: connect ECONNREFUSED teo.intl.tencentcloudapi.com');
    }) as unknown as typeof fetch;
    await expect(client(down).DescribeZones({} as never)).rejects.toEqual({
      message: 'network error',
    });
    const slow = ((_u: string, init: RequestInit) =>
      new Promise((_resolve, reject) => {
        init.signal?.addEventListener('abort', () =>
          reject(Object.assign(new Error('aborted'), { name: 'AbortError' })),
        );
      })) as unknown as typeof fetch;
    await expect(client(slow).DescribeZones({} as never)).rejects.toMatchObject({
      name: 'AbortError',
    });
  });

  test('a body over the cap is refused', async () => {
    const f = (async () =>
      new Response('x'.repeat(2 * 1024 * 1024 + 1), { status: 200 })) as unknown as typeof fetch;
    await expect(client(f).DescribeZones({} as never)).rejects.toEqual({
      message: 'response too large',
    });
  });
});
