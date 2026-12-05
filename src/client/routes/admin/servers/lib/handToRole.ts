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
