import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex } from '@noble/hashes/utils.js';
import { hashKey } from '@tanstack/svelte-query';
import { getContext, setContext, untrack } from 'svelte';

// Only these digests leave memory. Never persist the title, subject, facts or action URLs.
const digest = (parts: unknown[]) => bytesToHex(sha256(new TextEncoder().encode(hashKey(parts))));
const prefix = (source: string) => digest([source]) + '.';
const LIMIT = 1000;

export interface Alert {
  id: string;
  title: string;
  detail: string;
}

export function alertFor(source: string, condition: unknown, title: string, detail: string): Alert {
  return { id: prefix(source) + digest([source, condition]), title, detail };
}

/** One instance per signed-in administrator, shared by the whole Servers section. */
export class Acknowledgments {
  readonly key: string | null;
  private saved = $state.raw(new Set<string>());
  last = $state.raw<string[]>([]);
  temporary = $state(false);

  constructor(scope?: string) {
    this.key = scope ? 'fcp.servers.ack.v1.' + scope : null;
    this.sync();
  }

  sync() {
    if (!this.key) return;
    let raw: string | null;
    try {
      raw = localStorage.getItem(this.key);
    } catch {
      this.temporary = true;
      return;
    }
    let ids: unknown;
    try {
      ids = JSON.parse(raw ?? '[]');
    } catch {
      ids = [];
    }
    this.saved = new Set(
      Array.isArray(ids)
        ? ids
            .slice(-LIMIT)
            .filter((s) => typeof s === 'string' && /^[a-f0-9]{64}\.[a-f0-9]{64}$/.test(s))
        : [],
    );
    this.last = [];
  }

  has(alert: Alert) {
    return this.saved.has(alert.id);
  }

  private write(ids: Set<string>) {
    this.saved = ids.size > LIMIT ? new Set([...ids].slice(-LIMIT)) : ids;
    if (!this.key || this.temporary) return;
    try {
      if (ids.size) localStorage.setItem(this.key, JSON.stringify([...this.saved]));
      else localStorage.removeItem(this.key);
    } catch {
      this.temporary = true;
    }
  }

  change(items: Alert[], acknowledge: boolean) {
    if (!this.key) return;
    const next = new Set(this.saved);
    for (const { id } of items) {
      if (acknowledge) next.add(id);
      else next.delete(id);
    }
    this.last = acknowledge ? items.map((a) => a.id) : [];
    this.write(next);
  }

  /** Only an authoritative, complete read may retire missing incidents. A
   * filtered list, pending query or error must never re-arm a still-live row. */
  reconcile(source: string, current: readonly Alert[]) {
    if (!this.saved.size) return;
    const live = new Set(current.map((a) => a.id));
    const part = prefix(source);
    const next = new Set([...this.saved].filter((id) => !id.startsWith(part) || live.has(id)));
    if (next.size !== this.saved.size) this.write(next);
  }
}

const context = Symbol('servers-acknowledgments');
export function provideAcknowledgments(scope: () => string | undefined) {
  const identity = $derived(scope());
  const current = $derived(new Acknowledgments(identity));
  setContext(context, () => current);
  $effect(() => {
    const store = current;
    function sync(event: StorageEvent) {
      if (!store.temporary && (event.key === null || event.key === store.key)) store.sync();
    }
    window.addEventListener('storage', sync);
    return () => window.removeEventListener('storage', sync);
  });
}

export function useAcknowledgments(): () => Acknowledgments {
  return getContext(context) ?? (() => disabled);
}

const disabled = new Acknowledgments();

/** Evaluate the feed reactively, but never prune on a click or another tab's storage event. */
export function observeAlerts(source: () => string, read: () => Alert[] | null) {
  const prefs = useAcknowledgments();
  $effect(() => {
    const store = prefs();
    const live = read();
    const key = source();
    if (live) untrack(() => store.reconcile(key, live));
  });
}

export function partitionAlerts<T>(
  items: readonly T[],
  identify: (item: T) => Alert,
  prefs: Acknowledgments,
) {
  const acknowledged: Alert[] = [];
  const pending = items.filter((item) => {
    const alert = identify(item);
    if (!prefs.has(alert)) return true;
    acknowledged.push(alert);
    return false;
  });
  return { pending, acknowledged };
}
