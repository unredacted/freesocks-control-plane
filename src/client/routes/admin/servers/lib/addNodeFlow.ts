/**
 * "Add a node" (Nodes, docs/servers.md "Add a node"), pure and unit-tested:
 * the dialog's steps and what each keeps on the rail, the checks on the name
 * and the public address, the bounded token it mints for the node role, and
 * the five stages a new node goes through until members can get it.
 *
 * Exports:
 *   ADD_NODE_STEPS / AddNodeStep         every step there is, in order (addNodeWords.ts
 *                                        `addNodeSteps` says which ones a node gets)
 *   nodeNameProblem(name, taken)         why a name cannot be used, or null (the role's DNS-label rule)
 *   publicAddressProblem(addr)           why an address cannot be used, or null (optional)
 *   nodeTokenRequest(input)              the token create body: admin:edges:register, this backend and name
 *   nodeTokenHref(input)                 the same token on the Tokens page (tokenPrefill)
 *   onlineStages(input)                  the five stages, their state and the detail line
 *   stageProgress(stages)                { done, total, percent, at } for the bar and the rail
 *   installerAvailable(release)          whether "On the machine" shows (a node role release is pinned)
 *   installCommand(fcpUrl, code)         the one line to run on the server
 *   enrollCodeRequest(input)             the install code's body: mode, name, email, address
 *   codeHint(code, now)                  "Expires at 11:42" / "Expired at 11:42" / "Used at 11:19"
 */
import type { CreateTokenRequest } from '../../../../../shared/contracts/tokens';
import { newTokenHref } from '../../tokenPrefill';
import type { NodeEnrollCodeRequest } from '../../../../../shared/contracts/servers';
import { nodeRoleReleasePinned } from '../../../../../shared/nodeRoleRelease';

export type AddNodeStep = 'serves' | 'name' | 'run' | 'online' | 'front' | 'done';
export const ADD_NODE_STEPS: readonly AddNodeStep[] = [
  'serves',
  'name',
  'run',
  'online',
  'front',
  'done',
];

/**
 * The node role's rule for a node name (ansible-role-freesocks `node_name`):
 * 3 to 30 lowercase letters and digits with single hyphens between them. The
 * role never rewrites a name, so one it would refuse is refused here first.
 */
const LABEL_RE = /^(?=.{3,30}$)[a-z0-9]+(?:-[a-z0-9]+)*$/;

export function nodeNameProblem(name: string, taken: readonly string[] = []): string | null {
  const n = name.trim();
  if (!n) return 'Give the node a name.';
  if (n.length < 3 || n.length > 30) return 'Use 3 to 30 characters.';
  if (!LABEL_RE.test(n))
    return 'Use lowercase letters and digits, with single hyphens between them.';
  if (taken.some((t) => t.toLowerCase() === n))
    return 'This name is taken on this backend. Choose a different name.';
  return null;
}

const V4_RE = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;

/** The machine's public IPv4 (`node_public_address`): optional, for a node behind NAT. */
export function publicAddressProblem(addr: string): string | null {
  const a = addr.trim();
  if (!a) return null;
  if (!V4_RE.test(a)) return 'Give an IPv4 address, like 203.0.113.7.';
  return null;
}

export interface NodeTokenInput {
  backendId: string;
  backendName: string;
  nodeName: string;
}

/**
 * The node role's token for this one node: `admin:edges:register` confined to
 * this backend and this node name, so it can enroll and report this node and
 * nothing else. No expiry: the role runs again with it (an update, a wipe).
 */
export function nodeTokenRequest(i: NodeTokenInput): CreateTokenRequest {
  return {
    name: nodeTokenName(i),
    scopes: ['admin:edges:register'],
    subjectType: 'service',
    expiresInDays: null,
    edgeRegistration: { backendServerIds: [i.backendId], nodeNames: [i.nodeName] },
  };
}

const nodeTokenName = (i: NodeTokenInput) => `Node role: ${i.nodeName} on ${i.backendName}`;

/** The same token, made on the Tokens page instead (the dialog there shows it once). */
export function nodeTokenHref(i: NodeTokenInput): string {
  return newTokenHref({
    scope: 'admin:edges:register',
    name: nodeTokenName(i),
    servers: [i.backendId],
    nodes: [i.nodeName],
  });
}

// --- the stages -------------------------------------------------------------------------------------

export type StageKey = 'called_in' | 'fetched' | 'machine' | 'proof' | 'members';
export type StageState = 'done' | 'current' | 'failed' | 'todo';

export interface OnlineStage {
  key: StageKey;
  label: string;
  state: StageState;
  /** A short fact at the end of the row ("11:19", "running", "Debian 13"); null for none. */
  detail: string | null;
}

/** What the stages read from the node's enrollment (`NodeIntentView`); null before it calls in. */
export interface StageIntent {
  stage: string;
  state: string;
  code: string | null;
  registeredAt: string;
  roleSeenAt?: string | null;
  appCheck?: { state: 'running' | 'passed' | 'failed' | 'unchecked'; code: string | null } | null;
  protection?: { state: string; need: string | null } | null;
}

const ORDER = [
  'registered',
  'bootstrap_available',
  'machine_applied',
  'machine_ready',
  'candidates_verified',
  'awaiting_approval',
  'activating',
  'live',
] as const;
const at = (stage: string) => ORDER.indexOf(stage as (typeof ORDER)[number]);

/** "11:19" in the viewer's own clock. */
function clock(iso: string | null | undefined): string | null {
  if (!iso) return null;
  const d = new Date(iso);
  return Number.isNaN(d.getTime())
    ? null
    : `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`;
}

/**
 * The five stages of a new node, in plain words. A direct node is proven by
 * FCP's app check; a fronted node's fourth stage is fronting it (its addresses
 * are tested there). A stopped node marks the stage it stopped at as failed.
 */
export function onlineStages(i: StageIntent | null, opts: { fronted: boolean }): OnlineStage[] {
  const s = i ? at(i.stage) : -1;
  const proofLabel = opts.fronted ? 'Fronting and address tests' : 'App check from FCP';
  const rows: Array<Omit<OnlineStage, 'state'> & { doneAt: number }> = [
    { key: 'called_in', label: 'Node registration', detail: clock(i?.registeredAt), doneAt: 0 },
    { key: 'fetched', label: 'Configuration download', detail: null, doneAt: 1 },
    { key: 'machine', label: 'Machine check', detail: null, doneAt: 3 },
    { key: 'proof', label: proofLabel, detail: null, doneAt: 4 },
    { key: 'members', label: 'Member access', detail: null, doneAt: 7 },
  ];
  let current = rows.findIndex((r) => s < r.doneAt);
  if (current === -1) current = rows.length;
  // A fronted node reaches its approval from machine_ready: its addresses are
  // tested once its fronting waits for the approval.
  if (
    opts.fronted &&
    rows[current]?.key === 'proof' &&
    i?.protection?.state === 'needs_you' &&
    i.protection.need === 'node_not_approved'
  )
    current += 1;
  const out: OnlineStage[] = rows.map((r, idx) => ({
    key: r.key,
    label: r.label,
    detail: r.detail,
    state: idx < current ? 'done' : idx === current ? 'current' : 'todo',
  }));
  const proof = out[3]!;
  if (!opts.fronted && proof.state === 'done') proof.detail = 'passed';
  const cur = out[current];
  if (!cur) return out;
  if (i?.state === 'blocked') {
    cur.state = 'failed';
    cur.detail = 'stopped';
    return out;
  }
  if (cur.key === 'proof' && !opts.fronted) {
    const c = i?.appCheck ?? null;
    cur.detail =
      c?.state === 'failed'
        ? 'failed'
        : c?.state === 'unchecked'
          ? 'test by hand'
          : c?.state === 'running'
            ? 'running'
            : 'check now';
    if (c?.state === 'failed') cur.state = 'failed';
  }
  if (cur.key === 'proof' && opts.fronted) cur.detail = i?.protection ? 'fronting' : 'set up';
  if (cur.key === 'members')
    cur.detail = i?.stage === 'activating' ? 'going live' : 'approval needed';
  return out;
}

export function stageProgress(stages: readonly OnlineStage[]): {
  done: number;
  total: number;
  percent: number;
  /** The stage under way, 1-based (the rail's "stage 4 of 5"); total + 1 when every one is done. */
  at: number;
} {
  const done = stages.filter((s) => s.state === 'done').length;
  const total = stages.length;
  // The stage under way counts half: the bar moves as soon as it starts.
  const busy = stages.some((s) => s.state === 'current') ? 0.5 : 0;
  return {
    done,
    total,
    percent: Math.round(((done + busy) / total) * 100),
    at: Math.min(done + 1, total + 1),
  };
}

// --- the one-line installer ("On the machine") -------------------------------------------------------

/** "On the machine" shows only while FCP pins a node role release for its script to run. */
export const installerAvailable = (release: { version: string; sha256: string }): boolean =>
  nodeRoleReleasePinned(release);

/**
 * The one line to run on the server (docs/servers.md "Installing a node with one
 * line"). With the script's hash from FCP, the line downloads it, checks it,
 * and only then runs it: whatever serves the script cannot swap what runs as
 * root. Without one (FCP has no fixed origin), the plain pipe.
 */
export function installCommand(
  fcpUrl: string,
  code: string,
  installer?: { url: string; sha256: string } | null,
): string {
  if (installer && /^[0-9a-f]{64}$/.test(installer.sha256))
    return (
      `curl -fsSL ${installer.url} -o fcp-node.sh && ` +
      `echo '${installer.sha256}  fcp-node.sh' | sha256sum -c - && ` +
      `sudo sh fcp-node.sh ${code}`
    );
  return `curl -fsSL ${fcpUrl}/install/node.sh | sudo sh -s -- ${code}`;
}

export interface EnrollInput {
  mode: string;
  name: string;
  /** The front server's certificate account, for a WebSocket node; '' = none. */
  acmeEmail: string;
  /** The machine's public IPv4 behind NAT; '' = the role finds it. */
  publicAddress: string;
}

/** The install code's request: what the code is tied to (empty extras left out). */
export function enrollCodeRequest(i: EnrollInput): NodeEnrollCodeRequest {
  return {
    mode: i.mode,
    name: i.name,
    ...(i.acmeEmail.trim() ? { acmeEmail: i.acmeEmail.trim() } : {}),
    ...(i.publicAddress.trim() ? { publicAddress: i.publicAddress.trim() } : {}),
  };
}

/** Why the certificate email cannot be used, or null (it is optional). */
export function acmeEmailProblem(email: string): string | null {
  const e = email.trim();
  if (!e) return null;
  return /^[^\s@]{1,64}@[^\s@]+\.[^\s@]+$/.test(e) && e.length <= 254
    ? null
    : 'Give an email address, like you@example.org.';
}

export type CodeState = 'waiting' | 'used' | 'expired';

/** Where a code is: used wins, then its expiry against the viewer's clock. */
export function codeState(
  c: { expiresAt: string; usedAt?: string | null; state?: CodeState | null },
  now: number,
): CodeState {
  if (c.state === 'used' || c.usedAt) return 'used';
  if (c.state === 'expired' || Date.parse(c.expiresAt) <= now) return 'expired';
  return 'waiting';
}

/** The line under the command. */
export function codeHint(
  c: { expiresAt: string; usedAt?: string | null; state?: CodeState | null },
  now: number,
): string {
  const s = codeState(c, now);
  if (s === 'used') {
    const at = clock(c.usedAt ?? null);
    return at ? `Code used at ${at}` : 'Code used';
  }
  return `${s === 'expired' ? 'Expired' : 'Expires'} at ${clock(c.expiresAt)}`;
}
