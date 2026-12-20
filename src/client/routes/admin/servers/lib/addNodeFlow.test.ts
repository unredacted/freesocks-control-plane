import { describe, expect, it } from 'vitest';
import { CreateTokenRequest } from '../../../../../shared/contracts/tokens';
import { parseNewTokenParams } from '../../tokenPrefill';
import {
  acmeEmailProblem,
  codeHint,
  codeState,
  enrollCodeRequest,
  installCommand,
  installerAvailable,
  nodeNameProblem,
  nodeTokenHref,
  nodeTokenRequest,
  onlineStages,
  publicAddressProblem,
  stageProgress,
  type StageIntent,
} from './addNodeFlow';

describe('nodeNameProblem', () => {
  it("takes the node role's DNS-label rule", () => {
    expect(nodeNameProblem('sin-direct-2')).toBeNull();
    expect(nodeNameProblem('abc')).toBeNull();
    expect(nodeNameProblem('')).toMatch(/Give the node a name/);
    expect(nodeNameProblem('ab')).toMatch(/3 to 30/);
    expect(nodeNameProblem('a'.repeat(31))).toMatch(/3 to 30/);
    for (const bad of ['Sin-1', 'sin--1', '-sin', 'sin-', 'sin_1', 'sin 1', 'sin.1'])
      expect(nodeNameProblem(bad)).toMatch(/lowercase/);
  });
  it('refuses a name another node has', () => {
    expect(nodeNameProblem('node-a', ['Node-A'])).toMatch(/taken/);
  });
});

describe('publicAddressProblem', () => {
  it('is optional, and an IPv4 when given', () => {
    expect(publicAddressProblem('')).toBeNull();
    expect(publicAddressProblem(' 203.0.113.7 ')).toBeNull();
    expect(publicAddressProblem('203.0.113.256')).toMatch(/IPv4/);
    expect(publicAddressProblem('2001:db8::1')).toMatch(/IPv4/);
    expect(publicAddressProblem('node.example.org')).toMatch(/IPv4/);
  });
});

describe('the node token', () => {
  const input = { backendId: 'srv1', backendName: 'eu-1', nodeName: 'sin-direct-2' };
  it('registers this node only: the register scope, this backend, this name, no expiry', () => {
    const body = nodeTokenRequest(input);
    expect(CreateTokenRequest.parse(body)).toEqual({
      name: 'Node role: sin-direct-2 on eu-1',
      scopes: ['admin:edges:register'],
      subjectType: 'service',
      expiresInDays: null,
      edgeRegistration: { backendServerIds: ['srv1'], nodeNames: ['sin-direct-2'] },
    });
  });
  it('the Tokens page link presets the same boundary', () => {
    const href = nodeTokenHref(input);
    expect(href.startsWith('/admin/tokens?')).toBe(true);
    expect(parseNewTokenParams(new URLSearchParams(href.split('?')[1]))).toEqual({
      scopes: ['admin:edges:register'],
      name: 'Node role: sin-direct-2 on eu-1',
      servers: ['srv1'],
      nodes: ['sin-direct-2'],
    });
  });
});

const intent = (over: Partial<StageIntent> = {}): StageIntent => ({
  stage: 'registered',
  state: 'pending',
  code: null,
  registeredAt: '2026-12-07T11:19:00Z',
  appCheck: null,
  protection: null,
  ...over,
});
const states = (i: StageIntent | null, fronted = false) =>
  onlineStages(i, { fronted }).map((s) => `${s.key}:${s.state}`);

describe('onlineStages', () => {
  it('waits for the node to call in before it enrolls', () => {
    expect(states(null)).toEqual([
      'called_in:current',
      'fetched:todo',
      'machine:todo',
      'proof:todo',
      'members:todo',
    ]);
  });

  it('follows the enrollment stage by stage', () => {
    expect(states(intent())[1]).toBe('fetched:current');
    expect(states(intent({ stage: 'bootstrap_available' }))[2]).toBe('machine:current');
    expect(states(intent({ stage: 'machine_applied' }))[2]).toBe('machine:current');
    expect(states(intent({ stage: 'machine_ready' }))[3]).toBe('proof:current');
    expect(states(intent({ stage: 'candidates_verified' }))[4]).toBe('members:current');
    expect(states(intent({ stage: 'live', state: 'ready' }))).toEqual([
      'called_in:done',
      'fetched:done',
      'machine:done',
      'proof:done',
      'members:done',
    ]);
  });

  it("a direct node's proof is FCP's app check", () => {
    const at = (appCheck: StageIntent['appCheck']) =>
      onlineStages(intent({ stage: 'machine_ready', appCheck }), { fronted: false })[3]!;
    expect(at(null)).toMatchObject({ label: 'App check from FCP', detail: 'check now' });
    expect(at({ state: 'passed', code: null })).toMatchObject({ detail: 'check now' });
    expect(at({ state: 'running', code: null })).toMatchObject({
      state: 'current',
      detail: 'running',
    });
    expect(at({ state: 'failed', code: 'timeout' })).toMatchObject({
      state: 'failed',
      detail: 'failed',
    });
    expect(at({ state: 'unchecked', code: 'not_configured' })).toMatchObject({
      state: 'current',
      detail: 'test by hand',
    });
    expect(
      onlineStages(intent({ stage: 'candidates_verified' }), { fronted: false })[3],
    ).toMatchObject({ state: 'done', detail: 'passed' });
  });

  it("a fronted node's proof is fronting it, done once its approval waits", () => {
    const ready = onlineStages(intent({ stage: 'machine_ready' }), { fronted: true });
    expect(ready[3]).toMatchObject({ label: 'Fronting and address tests', detail: 'set up' });
    const waiting = onlineStages(
      intent({
        stage: 'machine_ready',
        protection: { state: 'needs_you', need: 'node_not_approved' },
      }),
      { fronted: true },
    );
    expect(waiting.map((s) => s.state)).toEqual(['done', 'done', 'done', 'done', 'current']);
    expect(waiting[4]).toMatchObject({ detail: 'approval needed' });
  });

  it('a stopped node marks where it stopped', () => {
    expect(states(intent({ stage: 'bootstrap_available', state: 'blocked', code: 'x' }))[2]).toBe(
      'machine:failed',
    );
  });
});

describe('stageProgress', () => {
  it('counts done stages, the one under way at half', () => {
    expect(stageProgress(onlineStages(null, { fronted: false }))).toEqual({
      done: 0,
      total: 5,
      percent: 10,
      at: 1,
    });
    expect(
      stageProgress(onlineStages(intent({ stage: 'machine_ready' }), { fronted: false })),
    ).toEqual({ done: 3, total: 5, percent: 70, at: 4 });
    expect(
      stageProgress(onlineStages(intent({ stage: 'live', state: 'ready' }), { fronted: false })),
    ).toEqual({ done: 5, total: 5, percent: 100, at: 6 });
  });
});

describe('the one-line installer', () => {
  it('shows only while a node role release is pinned', () => {
    expect(installerAvailable({ version: '', sha256: '' })).toBe(false);
    expect(installerAvailable({ version: '2.0.0', sha256: '' })).toBe(false);
    expect(installerAvailable({ version: '2.0.0', sha256: 'a'.repeat(64) })).toBe(true);
  });
  it('is one line against this FCP', () => {
    expect(installCommand('https://fcp.example.org', 'FSE-7Q4K-M2XD')).toBe(
      'curl -fsSL https://fcp.example.org/install/node.sh | sudo sh -s -- FSE-7Q4K-M2XD',
    );
  });
  it("checks the script's hash before running it when FCP gives one", () => {
    const sha = 'ab'.repeat(32);
    expect(
      installCommand('https://fcp.example.org', 'FSE-7Q4K-M2XD', {
        url: 'https://nodes.fcp.example/install/node.sh',
        sha256: sha,
      }),
    ).toBe(
      'curl -fsSL https://nodes.fcp.example/install/node.sh -o fcp-node.sh && ' +
        `echo '${sha}  fcp-node.sh' | sha256sum -c - && sudo sh fcp-node.sh FSE-7Q4K-M2XD`,
    );
    // A malformed hash is never shown as a check.
    expect(
      installCommand('https://fcp.example.org', 'FSE-7Q4K-M2XD', { url: 'x', sha256: 'nope' }),
    ).toContain('| sudo sh -s --');
  });
  it('ties the code to the mode and name, and the extras only when given', () => {
    expect(
      enrollCodeRequest({
        mode: 'privacy',
        name: 'sin-direct-2',
        acmeEmail: ' ',
        publicAddress: '',
      }),
    ).toEqual({ mode: 'privacy', name: 'sin-direct-2' });
    expect(
      enrollCodeRequest({
        mode: 'freedom-ws',
        name: 'ams-ws-1',
        acmeEmail: ' ops@example.org ',
        publicAddress: '203.0.113.7',
      }),
    ).toEqual({
      mode: 'freedom-ws',
      name: 'ams-ws-1',
      acmeEmail: 'ops@example.org',
      publicAddress: '203.0.113.7',
    });
  });
  it('checks the certificate email, which is optional', () => {
    expect(acmeEmailProblem('')).toBeNull();
    expect(acmeEmailProblem('ops@example.org')).toBeNull();
    expect(acmeEmailProblem('ops@')).toMatch(/email/);
    expect(acmeEmailProblem('ops example.org')).toMatch(/email/);
  });
  it('says when the code expires, expired or was used', () => {
    const expiresAt = new Date(2026, 11, 8, 11, 42).toISOString();
    const before = new Date(2026, 11, 8, 11, 20).getTime();
    const after = new Date(2026, 11, 8, 11, 43).getTime();
    expect(codeState({ expiresAt }, before)).toBe('waiting');
    expect(codeHint({ expiresAt }, before)).toBe('Expires at 11:42');
    expect(codeState({ expiresAt }, after)).toBe('expired');
    expect(codeHint({ expiresAt }, after)).toBe('Expired at 11:42');
    expect(codeHint({ expiresAt, state: 'expired' }, before)).toBe('Expired at 11:42');
    const usedAt = new Date(2026, 11, 8, 11, 19).toISOString();
    expect(codeState({ expiresAt, usedAt }, after)).toBe('used');
    expect(codeHint({ expiresAt, usedAt }, after)).toBe('Code used at 11:19');
    expect(codeHint({ expiresAt, state: 'used' }, before)).toBe('Code used');
  });
});
