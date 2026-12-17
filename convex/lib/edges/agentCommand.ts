/**
 * What to run ON a node so that a provider whose edges are served by an
 * agent there (capability `nodeAgent`: LocalToNet) can forward to it: a PURE
 * function of the account, the origin's agent token and the tunnel's local
 * target, so the
 * admin's "Run this on the node" card and, later, the node role (which could
 * take the same values from FCP's bootstrap answer and run the agent as a
 * sidecar the way it runs WARP) build the same thing. docs/edges.md
 * § "LocalToNet tunnels".
 *
 * The token is a SECRET. It goes into a root-only file and the container reads
 * it from there (`LOCALTONET_AUTH_TOKEN_FILE`), so it never sits in a process's
 * arguments or the container's environment (`docker inspect`). `masked` builds
 * the same lines with the token replaced, for showing before the operator asks
 * to reveal it.
 */

/**
 * The agent image, pinned by digest (the multi-arch index of the tag): a tag
 * alone could move under a node. Read from Docker Hub 2026-12-16.
 */
export const LOCALTONET_AGENT_IMAGE =
  'localtonet/localtonet:9.0.0@sha256:ab7290effdf738a82adaa2d9c7f56f098356a143b24503fa13ab9440e340a4aa';

/**
 * One agent per provider account on a node: each account's token is its own,
 * so two accounts' agents on one node must not share a token file or a
 * container (running the second account's lines would stop the first's agent
 * and every address it serves). Both are named by `agentKey(account)`: a short
 * stable hash of the account's id, the same on every run.
 */
export const LOCALTONET_TOKEN_DIR = '/etc/localtonet';
export const localtonetTokenPath = (key: string) => `${LOCALTONET_TOKEN_DIR}/${key}.token`;
export const localtonetContainer = (key: string) => `fcp-localtonet-${key}`;

/** FNV-1a (32 bit) of the account's id as 8 hex digits: a name, never a secret. */
export function agentKey(account: string): string {
  let h = 0x811c9dc5;
  for (let i = 0; i < account.length; i++) {
    h ^= account.charCodeAt(i);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h.toString(16).padStart(8, '0');
}

/** What stands in for the token until the operator reveals it. */
export const AGENT_TOKEN_MASK = '<token hidden>';

/** A LocalToNet token as the provider issues them (33 characters; a little slack either way). */
const TOKEN_RE = /^[A-Za-z0-9_-]{16,128}$/;

export interface AgentCommandInput {
  /** The provider account the token belongs to (its id): names the file and container. */
  account: string;
  /** The origin's agent token (never logged). */
  token: string;
  /** The tunnel's local target on the node: what the agent dials. */
  localIp: string;
  localPort: number;
  /** Absent = the token, as is. */
  masked?: boolean;
}

export interface AgentCommand {
  /** One shell line each, run in order as root (or with sudo). */
  lines: string[];
  /** One line that shows whether the listener answers where the agent dials. */
  check: string;
  image: string;
}

/**
 * The lines that put the agent on the node and keep it running. One agent per
 * account: running them again replaces that account's container, never adds a
 * second, and never touches another account's. The
 * agent shares the host's network so `127.0.0.1` is the node itself.
 * Throws on a token that is not a token (it would break the shell line).
 */
export function localtonetAgentCommand(input: AgentCommandInput): AgentCommand {
  if (!TOKEN_RE.test(input.token)) throw new Error('agent token: unexpected shape');
  if (!/^(?:\d{1,3}\.){3}\d{1,3}$/.test(input.localIp))
    throw new Error('agent target: not an IPv4');
  if (!Number.isInteger(input.localPort) || input.localPort < 1 || input.localPort > 65535)
    throw new Error('agent target: bad port');
  if (!input.account) throw new Error('agent account: missing');
  const token = input.masked ? AGENT_TOKEN_MASK : input.token;
  const key = agentKey(input.account);
  const path = localtonetTokenPath(key);
  const name = localtonetContainer(key);
  return {
    lines: [
      `install -d -m 0700 ${LOCALTONET_TOKEN_DIR}`,
      `(umask 077; printf '%s\\n' '${token}' > ${path})`,
      `docker rm -f ${name} 2>/dev/null; docker run -d --name ${name} --restart unless-stopped --network host -v ${path}:/run/localtonet/token:ro -e LOCALTONET_AUTH_TOKEN_FILE=/run/localtonet/token ${LOCALTONET_AGENT_IMAGE}`,
    ],
    check: `nc -z -w 3 ${input.localIp} ${input.localPort} && echo listener answers`,
    image: LOCALTONET_AGENT_IMAGE,
  };
}
