// @vitest-environment node
/**
 * Sign-in when the session signer misbehaves (src/client/lib/pop.ts): a
 * timed-out first key mint gets one slower retry before the browser falls back
 * to a cookie-only session, and a cookie-only sign-in tells the server why
 * (fsPopUnbound) so the admin dashboard can explain the POP_REQUIRED readiness.
 */
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';

vi.mock('./serverClock', () => ({ serverTimeOffset: async () => 0 }));

type Reply = Record<string, unknown> | 'hang';
let replies: Reply[] = [];
let constructed = 0;

vi.mock('./pop-worker?worker&inline', () => ({
  default: class FakeWorker {
    onmessage: ((e: MessageEvent) => void) | null = null;
    onerror: (() => void) | null = null;
    constructor() {
      constructed++;
    }
    postMessage(msg: { id: number }) {
      const r = replies.shift() ?? 'hang';
      if (r === 'hang') return;
      queueMicrotask(() => this.onmessage?.({ data: { id: msg.id, ...r } } as MessageEvent));
    }
  },
}));

const LOGIN = '/api/v1/auth/account-login';

beforeEach(() => {
  vi.resetModules();
  vi.useFakeTimers();
  replies = [];
  constructed = 0;
  // pop.ts checks `typeof Worker` before constructing the (mocked) bundled one.
  vi.stubGlobal('Worker', class {});
});
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

async function login(): Promise<Record<string, unknown>> {
  const { augmentLoginBody } = await import('./pop');
  const p = augmentLoginBody(LOGIN, 'POST', JSON.stringify({ accountId: 'x', captchaToken: 't' }));
  await vi.runAllTimersAsync();
  return JSON.parse((await p)!) as Record<string, unknown>;
}

describe('session key at sign-in', () => {
  test('a timed-out first mint is retried once, then binds', async () => {
    replies = ['hang', { ok: true, pubB64: 'PUB', alg: 'EdDSA' }];
    const body = await login();
    expect(body).toMatchObject({ accountId: 'x', fsPopPub: 'PUB', fsPopAlg: 'EdDSA' });
    expect(body.fsPopUnbound).toBeUndefined();
  });

  test('two timeouts sign in cookie-only and say "timeout"', async () => {
    replies = ['hang', 'hang'];
    const body = await login();
    expect(body.fsPopPub).toBeUndefined();
    expect(body.fsPopUnbound).toBe('timeout');
  });

  test('a tagged Worker failure is reported as its reason, without a retry', async () => {
    replies = [{ ok: false, error: 'SecurityError: denied', reason: 'storage' }, 'hang'];
    expect((await login()).fsPopUnbound).toBe('storage');
    expect(replies).toEqual(['hang']); // the second reply was never asked for
  });

  test('an untagged Worker error is "other"; an ok reply without a key is "worker-error"', async () => {
    replies = [{ ok: false, error: 'TypeError: boom' }];
    expect((await login()).fsPopUnbound).toBe('other');
    vi.resetModules();
    replies = [{ ok: true }];
    expect((await login()).fsPopUnbound).toBe('worker-error');
  });

  test('a browser without Workers says "no-worker"', async () => {
    vi.stubGlobal('Worker', undefined);
    expect((await login()).fsPopUnbound).toBe('no-worker');
    expect(constructed).toBe(0);
  });
});
