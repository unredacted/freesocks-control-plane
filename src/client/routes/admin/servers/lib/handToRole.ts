/**
 * Handing an adopted node to the node role (docs/servers.md "Handing an
 * adopted node to the node role"): the role command the node page shows while
 * FCP waits for the run, and the card's words. Pure, unit-tested.
 */
import type { NodeTakeoverView } from '../../../../../shared/contracts/servers';

/** A shell word: as it is when plain, else single-quoted. */
function shellWord(s: string): string {
  return /^[A-Za-z0-9._:@/=+-]+$/.test(s) ? s : `'${s.replace(/'/g, `'"'"'`)}'`;
}

/**
 * The role run that takes this node over. It passes the node's name, its mode,
 * the machine name the admin gave and the addresses FCP has for it: FCP accepts the enrollment only from the
 * same machine reporting those (`servers.takeover_mismatch` otherwise).
 */
export function handToRoleCommand(
  node: { name: string; mode: string },
  t: Pick<NodeTakeoverView, 'machineName' | 'managementAddress' | 'publicV4'>,
): string {
  const vars: [string, string][] = [
    ['target', t.machineName],
    ['operation_mode', 'deploy'],
    ['node_mode', node.mode],
    ['node_name', node.name],
    // What FCP checks the run's machine name against, whatever the inventory says.
    ['node_machine_name', t.machineName],
    ['node_management_address', t.managementAddress],
  ];
  if (t.publicV4) vars.push(['node_public_address', t.publicV4]);
  return [
    'ansible-playbook playbook.yml',
    ...vars.map(([k, v]) => `-e ${shellWord(`${k}=${v}`)}`),
  ].join(' ');
}

/** One sentence for where the hand-over is. */
export function handToRoleSentence(state: NodeTakeoverView['state']): string {
  switch (state) {
    case 'awaiting_role':
      return 'Waiting for the node role. Run this on your Ansible host:';
    case 'enrolled':
      return 'The node role took this node over. Waiting for its run to finish.';
    case 'done':
      return 'The node role runs this machine now.';
  }
}

// --- a NEW node with the node role (Add a node, "With Ansible") -------------------------------------

/**
 * What the "With Ansible" step prints: everything the node role needs to
 * enroll a new machine as this node. The variable names are the role's own
 * (ansible-role-freesocks `defaults/main.yml`); the token is never in any of
 * it, only the vault variable that holds it.
 */
export interface NewNodeRun {
  /** FCP's own address, what the role calls (`fcp_api_url`). */
  fcpUrl: string;
  /** The backend's slug in FCP (`fcp_remnawave_panel_slug`). */
  backendSlug: string;
  mode: string;
  name: string;
  /** The machine's public IPv4 when it is behind NAT (`node_public_address`); '' = the role finds it. */
  publicAddress: string;
  /** The mode runs a front server (WebSocket): it needs an ACME account address. */
  frontServer: boolean;
}

/** The vault variable the snippet reads the token from. */
export const TOKEN_VAULT_VAR = 'vault_fcp_api_token';

/** The playbook vars (group_vars or the play's `vars:`), YAML. */
export function newNodeVars(r: NewNodeRun): string {
  const lines = [
    `fcp_api_url: "${r.fcpUrl}"`,
    `fcp_api_token: "{{ ${TOKEN_VAULT_VAR} }}"`,
    `fcp_remnawave_panel_slug: "${r.backendSlug}"`,
  ];
  // The front server registers with the ACME provider under this address.
  if (r.frontServer) lines.push('remnawave_caddy_email: "you@example.org"');
  return lines.join('\n');
}

/** One inventory line: the node name is the host, at its public address when it is known. */
export function newNodeInventoryLine(r: Pick<NewNodeRun, 'name' | 'publicAddress'>): string {
  return `${r.name} ansible_host=${r.publicAddress || 'SERVER_ADDRESS'} ansible_user=root`;
}

/** The exact deploy run for this node. */
export function newNodeCommand(r: Pick<NewNodeRun, 'mode' | 'name' | 'publicAddress'>): string {
  const vars: [string, string][] = [
    ['target', r.name],
    ['operation_mode', 'deploy'],
    ['node_mode', r.mode],
    ['node_name', r.name],
  ];
  if (r.publicAddress) vars.push(['node_public_address', r.publicAddress]);
  return [
    'ansible-playbook -i hosts playbook.yml',
    ...vars.map(([k, v]) => `-e ${shellWord(`${k}=${v}`)}`),
  ].join(' ');
}

/** Putting the token in the vault, read from the terminal so it never lands in shell history. */
export const VAULT_COMMAND = `ansible-vault encrypt_string --stdin-name ${TOKEN_VAULT_VAR}`;
