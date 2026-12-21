/**
 * The signing Worker's key mint, run in-process: `self` is stubbed to capture
 * the message listener and IndexedDB is a small in-memory fake. Real WebCrypto.
 *
 * The case it pins: a sign-in whose first mint times out retries, and that
 * retry reaches the Worker while the first mint is still running. Two mints at
 * once would each find the store empty and generate different keys; the server
 * could then bind one while IndexedDB keeps the other, and every later signed
 * request fails.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

type Reply = { id: number; ok: boolean; pubB64?: string; error?: string };

/** Minimal IndexedDB: one database, one object store, async callbacks. */
function fakeIndexedDb(store: Map<string, unknown>) {
  const later = (f: () => void) => setTimeout(f, 0);
  const db = {
    objectStoreNames: { contains: () => true },
    createObjectStore: () => undefined,
    close: () => undefined,
    transaction: () => {
      const tx: {
        oncomplete?: () => void;
        onerror?: () => void;
        error: null;
        objectStore: () => unknown;
      } = {
        error: null,
        objectStore: () => ({
          get: (k: string) => {
            const req: { result?: unknown; onsuccess?: () => void; onerror?: () => void } = {};
            later(() => {
              req.result = store.get(k);
              req.onsuccess?.();
            });
            return req;
          },
          put: (v: unknown, k: string) => {
            later(() => {
              store.set(k, v);
              tx.oncomplete?.();
            });
          },
          delete: (k: string) => {
            later(() => {
              store.delete(k);
              tx.oncomplete?.();
            });
          },
        }),
      };
      return tx;
    },
  };
  return {
    open: () => {
      const req: { result?: unknown; onsuccess?: () => void; onupgradeneeded?: () => void } = {};
      later(() => {
        req.result = db;
        req.onsuccess?.();
      });
      return req;
    },
  };
}

describe('pop-worker: one key mint per realm at a time', () => {
  let listener: ((e: MessageEvent) => void) | null;
  let replies: Reply[];
  let store: Map<string, unknown>;

  beforeEach(async () => {
    vi.resetModules();
    listener = null;
    replies = [];
    store = new Map();
    vi.stubGlobal('self', {
      postMessage: (m: Reply) => replies.push(m),
      addEventListener: (_t: string, cb: (e: MessageEvent) => void) => {
        listener = cb;
      },
    });
    vi.stubGlobal('indexedDB', fakeIndexedDb(store));
    await import('./pop-worker');
  });

  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  const send = (msg: Record<string, unknown>) => listener!({ data: msg } as MessageEvent);
  const replyTo = async (id: number): Promise<Reply> => {
    await vi.waitFor(() => expect(replies.some((r) => r.id === id)).toBe(true));
    return replies.find((r) => r.id === id)!;
  };

  it('overlapping ensureKey calls share one generated key, and that is the key stored', async () => {
    const gen = vi.spyOn(crypto.subtle, 'generateKey');
    send({ id: 1, type: 'ensureKey', realm: 'member' });
    send({ id: 2, type: 'ensureKey', realm: 'member' });
    const [a, b] = [await replyTo(1), await replyTo(2)];
    expect(a.ok && b.ok).toBe(true);
    expect(b.pubB64).toBe(a.pubB64);
    expect(gen).toHaveBeenCalledTimes(1);

    // A later call loads the stored key: the same one the replies carried.
    send({ id: 3, type: 'ensureKey', realm: 'member' });
    expect((await replyTo(3)).pubB64).toBe(a.pubB64);
    expect(gen).toHaveBeenCalledTimes(1);
  });

  it('realms mint separately', async () => {
    send({ id: 1, type: 'ensureKey', realm: 'member' });
    send({ id: 2, type: 'ensureKey', realm: 'admin' });
    const [m, ad] = [await replyTo(1), await replyTo(2)];
    expect(m.ok && ad.ok).toBe(true);
    expect(ad.pubB64).not.toBe(m.pubB64);
    expect(store.size).toBe(2);
  });

  it('a logout sent during a mint is not undone by that mint', async () => {
    send({ id: 1, type: 'ensureKey', realm: 'member' });
    send({ id: 2, type: 'clear', realm: 'member' });
    await replyTo(1);
    expect((await replyTo(2)).ok).toBe(true);
    expect(store.has('session:member')).toBe(false);
  });
});
