import { describe, expect, test } from 'vitest';
import {
  AGENT_TOKEN_MASK,
  LOCALTONET_AGENT_IMAGE,
  agentKey,
  localtonetAgentCommand,
  localtonetContainer,
  localtonetTokenPath,
} from './agentCommand';

const TOKEN = 'SECRETAGENTTOKEN0123456789abcdefg';
const ACCOUNT = 'acct-one';

describe('the command for a node agent', () => {
  test('a pure function of the token and the local target', () => {
    const a = localtonetAgentCommand({
      account: ACCOUNT,
      token: TOKEN,
      localIp: '127.0.0.1',
      localPort: 443,
    });
    const b = localtonetAgentCommand({
      account: ACCOUNT,
      token: TOKEN,
      localIp: '127.0.0.1',
      localPort: 443,
    });
    expect(a).toEqual(b);
    expect(a.check).toBe('nc -z -w 3 127.0.0.1 443 && echo listener answers');
    expect(a.image).toBe(LOCALTONET_AGENT_IMAGE);
  });

  test('the token goes into a root-only file, never into arguments or the environment', () => {
    const { lines } = localtonetAgentCommand({
      account: ACCOUNT,
      token: TOKEN,
      localIp: '127.0.0.1',
      localPort: 443,
    });
    const withToken = lines.filter((l) => l.includes(TOKEN));
    expect(withToken).toHaveLength(1);
    expect(withToken[0]).toMatch(
      /^\(umask 077; printf '%s\\n' '[^']+' > \/etc\/localtonet\/[0-9a-f]{8}\.token\)$/,
    );
    const run = lines.find((l) => l.includes('docker run'))!;
    expect(run).not.toContain(TOKEN);
    expect(run).toContain(`-v ${localtonetTokenPath(agentKey(ACCOUNT))}:/run/localtonet/token:ro`);
    expect(run).toContain('-e LOCALTONET_AUTH_TOKEN_FILE=/run/localtonet/token');
    // The node itself is 127.0.0.1 to the agent; a restart policy keeps it running.
    expect(run).toContain('--network host');
    expect(run).toContain('--restart unless-stopped');
    // Pinned by digest: a moving tag never reaches a node.
    expect(LOCALTONET_AGENT_IMAGE).toMatch(/:[0-9.]+@sha256:[0-9a-f]{64}$/);
  });

  test('masked, the lines are the same with the token replaced', () => {
    const open = localtonetAgentCommand({
      account: ACCOUNT,
      token: TOKEN,
      localIp: '127.0.0.1',
      localPort: 443,
    });
    const masked = localtonetAgentCommand({
      account: ACCOUNT,
      token: TOKEN,
      localIp: '127.0.0.1',
      localPort: 443,
      masked: true,
    });
    expect(JSON.stringify(masked)).not.toContain(TOKEN);
    expect(masked.lines.map((l) => l.replace(AGENT_TOKEN_MASK, TOKEN))).toEqual(open.lines);
  });

  test('refuses a token or target that would break the shell line', () => {
    expect(() =>
      localtonetAgentCommand({
        account: ACCOUNT,
        token: "x'; rm -rf / #aaaaaaaa",
        localIp: '127.0.0.1',
        localPort: 1,
      }),
    ).toThrow();
    expect(() =>
      localtonetAgentCommand({
        account: ACCOUNT,
        token: TOKEN,
        localIp: '127.0.0.1; id',
        localPort: 1,
      }),
    ).toThrow();
    expect(() =>
      localtonetAgentCommand({
        account: ACCOUNT,
        token: TOKEN,
        localIp: '127.0.0.1',
        localPort: 0,
      }),
    ).toThrow();
  });

  test("two accounts' agents on one node keep their own file and container", () => {
    const one = localtonetAgentCommand({
      account: 'acct-one',
      token: TOKEN,
      localIp: '127.0.0.1',
      localPort: 443,
    });
    const two = localtonetAgentCommand({
      account: 'acct-two',
      token: TOKEN,
      localIp: '127.0.0.1',
      localPort: 443,
    });
    const k1 = agentKey('acct-one');
    const k2 = agentKey('acct-two');
    expect(k1).toMatch(/^[0-9a-f]{8}$/);
    expect(k1).not.toBe(k2);
    expect(agentKey('acct-one')).toBe(k1);
    for (const [cmd, own, other] of [
      [one, k1, k2],
      [two, k2, k1],
    ] as const) {
      const all = cmd.lines.join('\n');
      expect(all).toContain(localtonetTokenPath(own));
      expect(all).toContain(`docker rm -f ${localtonetContainer(own)} `);
      expect(all).toContain(`--name ${localtonetContainer(own)} `);
      expect(all).not.toContain(other);
    }
  });
});
