import { describe, expect, it } from 'vitest';
import { handToRoleCommand, handToRoleSentence } from './handToRole';

describe('handToRoleCommand', () => {
  it('passes the name, the mode and both addresses FCP has', () => {
    expect(
      handToRoleCommand(
        { name: 'quiet-falcon', mode: 'freedom-reality' },
        { machineName: 'node7', managementAddress: '198.51.100.4', publicV4: '198.51.100.4' },
      ),
    ).toBe(
      'ansible-playbook playbook.yml -e target=node7 -e operation_mode=deploy' +
        ' -e node_mode=freedom-reality -e node_name=quiet-falcon -e node_machine_name=node7' +
        ' -e node_management_address=198.51.100.4 -e node_public_address=198.51.100.4',
    );
  });

  it('leaves the public address out when FCP has none', () => {
    const cmd = handToRoleCommand(
      { name: 'n1', mode: 'freedom-ws' },
      { machineName: 'n1.example.org', managementAddress: 'n1.example.org', publicV4: null },
    );
    expect(cmd).toContain('-e node_management_address=n1.example.org');
    expect(cmd).not.toContain('node_public_address');
  });

  it('quotes a value the shell would split', () => {
    const cmd = handToRoleCommand(
      { name: 'Old Node', mode: 'm' },
      { machineName: 'h', managementAddress: 'x', publicV4: null },
    );
    expect(cmd).toContain("-e 'node_name=Old Node'");
  });
});

describe('handToRoleSentence', () => {
  it('words each state', () => {
    expect(handToRoleSentence('awaiting_role')).toMatch(/Waiting for the node role/);
    expect(handToRoleSentence('enrolled')).toMatch(/took this node over/);
    expect(handToRoleSentence('done')).toMatch(/runs this machine now/);
  });
});
