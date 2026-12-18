/**
 * Ordinary A / AAAA lookups of a batch of names at no more than `perSecond`
 * lookups a second: each lookup starts on its own slot, so the pace holds
 * whatever the answers take. Without a rate every lookup starts at once (one
 * candidate's answers). The resolvers are injected: FCP's Node sockets
 * (probeSockets.resolveNames) in a deployment, a fixture in tests.
 */
export interface PacedResolvers {
  /** Answers of one family; [] when the name has none (never throws). */
  resolve4(name: string): Promise<string[]>;
  resolve6(name: string): Promise<string[]>;
  sleep(ms: number): Promise<void>;
}

export interface NameAnswers {
  v4: string[];
  v6: string[];
}

export async function resolvePaced(
  r: PacedResolvers,
  names: readonly string[],
  withV6: boolean,
  perSecond?: number,
): Promise<NameAnswers[]> {
  const slot = perSecond && perSecond > 0 ? 1000 / perSecond : 0;
  const pending: Promise<NameAnswers>[] = [];
  for (const name of names) {
    const v4 = r.resolve4(name);
    if (slot) await r.sleep(slot);
    let v6: Promise<string[]> = Promise.resolve([]);
    if (withV6) {
      v6 = r.resolve6(name);
      if (slot) await r.sleep(slot);
    }
    pending.push(Promise.all([v4, v6]).then(([a, b]) => ({ v4: a, v6: b })));
  }
  return Promise.all(pending);
}
