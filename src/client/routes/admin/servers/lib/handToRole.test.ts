import { describe, expect, it } from 'vitest';
import {
  VAULT_COMMAND,
  handToRoleCommand,
  handToRoleSentence,
  newNodeCommand,
  newNodeInventoryLine,
  newNodeVars,
} from './handToRole';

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

describe('a new node with the node role', () => {
  const run = {
    fcpUrl: 'https://fcp.example.org',
    backendSlug: 'remnawave-primary',
    mode: 'privacy-reality',
    name: 'sin-direct-2',
    publicAddress: '',
    frontServer: false,
  };
  it("prints the role's own variables, the token only as its vault variable", () => {
    expect(newNodeVars(run)).toBe(
      [
        'fcp_api_url: "https://fcp.example.org"',
        'fcp_api_token: "{{ vault_fcp_api_token }}"',
        'fcp_remnawave_panel_slug: "remnawave-primary"',
      ].join('\n'),
    );
    expect(newNodeVars({ ...run, frontServer: true })).toContain('remnawave_caddy_email:');
  });
  it('one inventory line, at the public address when known', () => {
    expect(newNodeInventoryLine(run)).toBe(
      'sin-direct-2 ansible_host=SERVER_ADDRESS ansible_user=root',
    );
    expect(newNodeInventoryLine({ ...run, publicAddress: '203.0.113.7' })).toBe(
      'sin-direct-2 ansible_host=203.0.113.7 ansible_user=root',
    );
  });
  it('the exact deploy run', () => {
    expect(newNodeCommand(run)).toBe(
      'ansible-playbook -i hosts playbook.yml -e target=sin-direct-2 -e operation_mode=deploy' +
        ' -e node_mode=privacy-reality -e node_name=sin-direct-2',
    );
    expect(newNodeCommand({ ...run, publicAddress: '203.0.113.7' })).toMatch(
      / -e node_public_address=203\.0\.113\.7$/,
    );
  });
  it('the vault command reads the token from the terminal, never from the command line', () => {
    expect(VAULT_COMMAND).toBe('ansible-vault encrypt_string --stdin-name vault_fcp_api_token');
  });
});
