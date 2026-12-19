/**
 * Where FCP dials an operator-supplied address, decided apart from the socket
 * (no runtime of its own: the V8 checks pass a resolver that asks FCP's Node
 * sockets, tests pass a fake). A name is resolved and EVERY answer must be a
 * public literal: the checks run from the control plane's own network, so a
 * name pointing at a private range would turn them into an internal port
 * scanner. The caller then dials one of THOSE verified literals, never the
 * name again: a second resolution could answer differently (DNS rebinding)
 * and reach an address the check never saw.
 */
import { isPublicIpLiteral } from './ip';
import { shortError } from './probes/types';

function codeOf(err: unknown): string {
  const e = err as { name?: string; code?: string; cause?: { code?: string } };
  return String(e?.cause?.code ?? e?.code ?? e?.name ?? '');
}

/**
 * Resolve a name and refuse any answer outside public address space. Returns
 * the literals (so the caller can dial an address it has verified) or an error.
 */
export async function resolvePublic(
  name: string,
  lookup: (n: string) => Promise<string[]>,
): Promise<{ ok: true; addresses: string[] } | { ok: false; error: string }> {
  let addresses: string[];
  try {
    addresses = await lookup(name);
  } catch (err) {
    const code = codeOf(err);
    return { ok: false, error: shortError(code || 'resolve_failed', 60, [name]) };
  }
  if (addresses.length === 0) return { ok: false, error: 'no_address' };
  // EVERY answer must be public: one private answer is enough for a
  // round-robin name to reach the control plane's own network.
  if (!addresses.every((a) => isPublicIpLiteral(a))) return { ok: false, error: 'private_address' };
  return { ok: true, addresses };
}

export type DialAddress = { ok: true; host: string; all: string[] } | { ok: false; error: string };

/**
 * Where to dial a target: a public literal as is, a name resolved with EVERY
 * answer public, then one of those verified literals (never the name again).
 */
export async function dialAddress(
  address: string,
  resolve: (name: string) => Promise<string[]>,
): Promise<DialAddress> {
  const literal = /^[0-9.]+$/.test(address) || address.includes(':');
  if (literal)
    return isPublicIpLiteral(address)
      ? { ok: true, host: address, all: [address] }
      : { ok: false, error: 'private_address' };
  const r = await resolvePublic(address, resolve);
  return r.ok
    ? { ok: true, host: r.addresses[0]!, all: r.addresses }
    : { ok: false, error: r.error };
}
