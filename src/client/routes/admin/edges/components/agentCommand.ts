/**
 * Words for the "Run this on the node" card (EdgeAgentCard.svelte): an address
 * served by an agent on its node (LocalToNet). Pure, so they are tested
 * without a browser.
 */
import type { EdgeAgentCommand } from '@shared/contracts/edges';

type Ready = Extract<EdgeAgentCommand, { state: 'ready' }>;

/** The lines as one block to paste into a root shell, the check last. */
export function agentCommandText(v: Ready): string {
  return [
    ...v.lines,
    '',
    '# Check that the listener answers where the agent sends traffic:',
    v.check,
  ].join('\n');
}

export interface AgentCommandWords {
  lead: string;
  notes: string[];
  /** Why there is nothing to run yet (null when there is a command). */
  missing: string | null;
}

export function agentCommandWords(v: EdgeAgentCommand | null, waiting: boolean): AgentCommandWords {
  const lead = waiting
    ? 'The tunnel is made and waits for the LocalToNet agent on its node. Run these lines there as root. Each node needs them once: later addresses of the node use the same agent.'
    : 'The LocalToNet agent on the node serves this address. Run these lines again only to put the agent on a new machine.';
  if (!v) return { lead, notes: [], missing: null };
  if (v.state === 'ready')
    return {
      lead,
      notes: [
        `The agent sends traffic to ${v.localIp}:${v.localPort} on the node.`,
        "The token is a secret: anyone with it can serve this node's addresses. It is kept in a file only root can read.",
        'Needs Docker on the node. FCP puts the address in use only after its own check passes through it.',
        ...(v.revealed ? [] : ['Show the token to copy the lines.']),
      ],
      missing: null,
    };
  const missing: Record<typeof v.state, string> = {
    not_agent: 'This address needs nothing on the node.',
    no_tunnel: 'Nothing to run yet: the tunnel is not made.',
    no_token: 'FCP holds no token for this node yet. Replace the address to make one.',
  };
  return { lead, notes: [], missing: missing[v.state] };
}
