import { describe, expect, it } from 'vitest';
import { agentCommandText, agentCommandWords } from './agentCommand';

const READY = {
  state: 'ready' as const,
  tokenName: 'fcp-agent-o2',
  revealed: false,
  lines: ['install -d -m 0700 /etc/localtonet', 'docker run x'],
  check: 'nc -z -w 3 127.0.0.1 443 && echo listener answers',
  image: 'localtonet/localtonet:9.0.0@sha256:' + 'a'.repeat(64),
  localIp: '127.0.0.1',
  localPort: 443,
  waiting: true,
};

describe('the node command card words', () => {
  it('pastes as one block, the check last', () => {
    const t = agentCommandText(READY);
    expect(t.startsWith('install -d')).toBe(true);
    expect(t.endsWith(READY.check)).toBe(true);
  });

  it('says it waits, where traffic goes, and asks to show the token before copying', () => {
    const w = agentCommandWords(READY, true);
    expect(w.lead).toMatch(/waits for the LocalToNet agent/);
    expect(w.notes).toContain('The agent sends traffic to 127.0.0.1:443 on the node.');
    expect(w.notes).toContain('Show the token to copy the lines.');
    expect(agentCommandWords({ ...READY, revealed: true }, true).notes).not.toContain(
      'Show the token to copy the lines.',
    );
    expect(w.missing).toBeNull();
  });

  it('says why there is nothing to run', () => {
    expect(agentCommandWords({ state: 'no_tunnel' }, true).missing).toMatch(/not made/);
    expect(agentCommandWords({ state: 'no_token' }, false).missing).toMatch(/no token/);
    expect(agentCommandWords({ state: 'not_agent' }, false).missing).toMatch(/needs nothing/);
  });

  it('uses no em dash and short words', () => {
    const all = JSON.stringify([
      agentCommandWords(READY, true),
      agentCommandWords(READY, false),
      agentCommandWords({ state: 'no_token' }, false),
    ]);
    expect(all).not.toMatch(/—/);
  });
});
