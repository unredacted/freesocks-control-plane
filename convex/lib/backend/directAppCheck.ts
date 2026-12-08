/**
 * FCP's app check on a DIRECT node (docs/servers.md "Node lifecycle"), pure.
 *
 * The check connects real client engines through the node's own test links
 * (one per server name, the same links a human test uses) and reads the egress
 * page. There is no control address: members reach a direct node at its own
 * address, so a refusal is excused only when the node's REALITY verdict
 * already predicts it for that engine.
 *
 *   passed     every link: at least one engine connected and came out of the
 *              node, every other one refused as predicted
 *   failed     a link where an engine failed that should not have, or a
 *              session that came out somewhere else (`egress_mismatch`)
 *   unchecked  the check could not say: no service, no engine for the
 *              transport, the service busy or out of time. Only then may an
 *              operator's hand test stand in for it.
 *
 * Exports:
 *   DIRECT_CHECK_ENGINES          the engines of the first link (later links run the first only)
 *   directCheckEngines(i, all)    the engines link i runs, of those the service holds
 *   judgeDirectAppCheck(input)    -> { state, code }
 *   handTestAllowed(check, svc)   whether an operator's "Works" tick may stand in
 *   appCheckOf(intent)            the stored check while it applies to what the node serves now
 *   APP_CHECK_LEASE_MS            a running check older than this is taken for lost
 *   appCheckAsOf(check, now)      the check as the page and the tick see it (a lost run is unchecked)
 */
import type {
  ClientCheckEngine,
  ClientCheckUncheckedCode,
} from '../../../src/shared/contracts/edgeCodes';
import { judge, type EngineRun } from '../edges/clientCheck/verdict';

export type DirectAppCheckState = 'running' | 'passed' | 'failed' | 'unchecked';

export interface DirectAppCheckOutcome {
  state: Exclude<DirectAppCheckState, 'running'>;
  /** Why it failed or said nothing (a session, verdict or unchecked code); null when passed. */
  code: string | null;
}

/**
 * The first link runs every address engine; each further server name runs only
 * the first engine the service holds, so a node with several names still fits
 * one action's budget. The names share the credential, the endpoint and the
 * keys: what a second engine would add, the first link already showed.
 */
export const DIRECT_CHECK_ENGINES: readonly ClientCheckEngine[] = ['xray', 'sing-box'];

export function directCheckEngines(
  index: number,
  held: readonly ClientCheckEngine[],
): ClientCheckEngine[] {
  const usable = DIRECT_CHECK_ENGINES.filter((e) => held.includes(e));
  return index === 0 ? usable : usable.slice(0, 1);
}

export type LinkAnswer =
  { ok: true; runs: EngineRun[] } | { ok: false; code: ClientCheckUncheckedCode };

export function judgeDirectAppCheck(input: {
  links: ReadonlyArray<{ sni: string; answer: LinkAnswer }>;
  expectedEgress: readonly string[];
  expectedRefusals: readonly ClientCheckEngine[];
}): DirectAppCheckOutcome {
  if (input.links.length === 0) return { state: 'unchecked', code: 'link_unavailable' };
  // A session that never ran says nothing about the node: the whole check is unchecked.
  for (const l of input.links) if (!l.answer.ok) return { state: 'unchecked', code: l.answer.code };
  for (const l of input.links) {
    const runs = (l.answer as { ok: true; runs: EngineRun[] }).runs;
    if (runs.length === 0) return { state: 'unchecked', code: 'no_engine' };
    const j = judge({
      candidate: runs,
      control: null,
      expectedEgress: [...input.expectedEgress],
      expectedRefusals: [...input.expectedRefusals],
    });
    if (j.ok) continue;
    if (j.verdict === 'egress_mismatch') return { state: 'failed', code: 'egress_mismatch' };
    const first = j.engines.find((e) => e.egress === null && !e.excused);
    return { state: 'failed', code: first?.code ?? j.verdict };
  }
  return { state: 'passed', code: null };
}

/**
 * The hand test is the fallback, never the rule: an operator's tick counts only
 * where FCP's check cannot run (no service on this deployment) or its latest
 * try for what the node serves now said nothing (`unchecked`). A failed or
 * running check, or none yet where it could run, keeps the tick off.
 */
export function handTestAllowed(
  check: { state: DirectAppCheckState } | null,
  serviceConfigured: boolean,
): { ok: true } | { ok: false; code: string } {
  if (!serviceConfigured) return { ok: true };
  if (!check) return { ok: false, code: 'servers.app_check_first' };
  if (check.state === 'unchecked' || check.state === 'passed') return { ok: true };
  if (check.state === 'running') return { ok: false, code: 'servers.app_check_running' };
  return { ok: false, code: 'servers.app_check_failed' };
}

/** A check that started this long ago and never finished is taken for lost. */
export const APP_CHECK_LEASE_MS = 3 * 60_000;

/**
 * The check as the node page shows it and the operator's tick judges it: a run
 * whose action died is lost after its lease and reads as `unchecked`
 * (`unavailable`), so the hand test the page then offers can also be confirmed.
 */
export function appCheckAsOf<C extends { state: DirectAppCheckState; code?: string; at: number }>(
  check: C | null,
  now: number,
): C | null {
  if (!check) return null;
  if (check.state === 'running' && now - check.at > APP_CHECK_LEASE_MS)
    return { ...check, state: 'unchecked', code: 'unavailable' };
  return check;
}

export interface StoredAppCheck {
  state: DirectAppCheckState;
  code?: string;
  at: number;
  machineRevision: number;
  configRevision?: string;
}

/**
 * The latest try while it was taken for the revisions the node serves now;
 * null otherwise (a node that moved is checked again).
 */
export function appCheckOf(intent: {
  appCheck?: StoredAppCheck;
  machineRevision: number;
  configRevision?: string;
}): StoredAppCheck | null {
  const c = intent.appCheck;
  if (!c) return null;
  if (c.machineRevision !== intent.machineRevision) return null;
  if ((c.configRevision ?? '') !== (intent.configRevision ?? '')) return null;
  return c;
}
