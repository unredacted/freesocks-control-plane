// @vitest-environment node
/**
 * `install/node.sh` (docs/servers.md "Installing a node with one line"): the
 * script is pinned to ONE version file (src/shared/nodeRoleRelease.ts), downloads
 * from nowhere but the role's GitHub release, and its refusals run as written.
 * The runs below stop before anything is installed: they need no root and no
 * network.
 */
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, describe, expect, test } from 'vitest';
import { NodeAppliedReport } from '../../src/shared/contracts/serverRequests';
import { NODE_ROLE_RELEASE, nodeRoleReleasePinned } from '../../src/shared/nodeRoleRelease';
import { NODE_ROLE_REPO, releaseUrl, renderNodeInstaller, validRelease } from './nodeInstaller';

const FCP = 'https://fcp.example';
const FAKE = { version: '2.0.0', sha256: 'a'.repeat(64) };
const CODE = 'FSE-7Q4K-M2XD';

const dir = mkdtempSync(join(tmpdir(), 'node-installer-'));
afterAll(() => rmSync(dir, { recursive: true, force: true }));
const osRelease = (name: string, body: string) => {
  const p = join(dir, name);
  writeFileSync(p, body);
  return p;
};

function run(script: string, args: string[], env: Record<string, string> = {}) {
  const r = spawnSync('sh', ['-s', '--', ...args], {
    input: script,
    encoding: 'utf8',
    env: { PATH: process.env.PATH ?? '/usr/bin:/bin', ...env },
    timeout: 10_000,
  });
  return { status: r.status, out: `${r.stdout}${r.stderr}` };
}

describe('the pin', () => {
  test('the version file is unset, or a usable version and SHA-256 together', () => {
    const { version, sha256 } = NODE_ROLE_RELEASE;
    if (version === '' && sha256 === '') {
      expect(nodeRoleReleasePinned(NODE_ROLE_RELEASE)).toBe(false);
      return;
    }
    expect(version).toMatch(/^\d+\.\d+\.\d+$/);
    expect(sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(validRelease(NODE_ROLE_RELEASE)).toBe(true);
    expect(nodeRoleReleasePinned(NODE_ROLE_RELEASE)).toBe(true);
  });

  test('the served script carries exactly the version file', () => {
    const s = renderNodeInstaller({ fcpUrl: FCP, release: NODE_ROLE_RELEASE });
    const pinned = validRelease(NODE_ROLE_RELEASE);
    expect(s).toContain(`ROLE_VERSION='${NODE_ROLE_RELEASE.version}'\n`);
    expect(s).toContain(`ROLE_SHA256='${NODE_ROLE_RELEASE.sha256}'\n`);
    expect(s).toContain(`ROLE_URL='${pinned ? releaseUrl(NODE_ROLE_RELEASE.version) : ''}'\n`);
    // No other version or digest is compiled in.
    expect(s.match(/^ROLE_(VERSION|SHA256|URL)=/gm)).toHaveLength(3);
    expect(s).not.toMatch(/@@[A-Z0-9_]+@@/);
  });

  test('a pinned release downloads only from the role repository, over HTTPS', () => {
    const s = renderNodeInstaller({ fcpUrl: FCP, release: FAKE });
    expect(s).toContain(`ROLE_VERSION='2.0.0'`);
    expect(s).toContain(`ROLE_SHA256='${'a'.repeat(64)}'`);
    expect(s).toContain(
      `ROLE_URL='${NODE_ROLE_REPO}/releases/download/v2.0.0/ansible-role-freesocks-2.0.0.tar.gz'`,
    );
    const urls = [...s.matchAll(/https?:\/\/[^\s'"]+/g)].map((m) => m[0]);
    for (const u of urls)
      expect(u.startsWith(FCP) || u.startsWith(`${NODE_ROLE_REPO}/`)).toBe(true);
    expect(s).toContain("--proto '=https' --tlsv1.2");
    // Checked before it is extracted; the code is written to a file, never a command line.
    expect(s.indexOf('sha256sum')).toBeLessThan(s.indexOf('tar -xzf'));
    expect(s).toContain('-e "@$WORK/enroll.json"');
    expect(s).not.toMatch(/ansible-playbook[^\n]*\$CODE/);
    expect(s).toContain('trap \'rm -rf "$WORK"\' EXIT');
  });

  test('a malformed pin renders as no pin', () => {
    for (const release of [
      { version: 'v2.0.0', sha256: FAKE.sha256 },
      { version: '2.0.0', sha256: 'ABC' },
      { version: '2.0.0', sha256: '' },
    ]) {
      const s = renderNodeInstaller({ fcpUrl: FCP, release });
      expect(s).toContain("ROLE_VERSION=''");
      expect(s).toContain("ROLE_URL=''");
    }
    expect(() =>
      renderNodeInstaller({ fcpUrl: "https://x.example'; rm -rf /", release: FAKE }),
    ).toThrow();
  });

  test('takes https, or plain http on loopback only', () => {
    expect(() => renderNodeInstaller({ fcpUrl: 'http://fcp.example', release: FAKE })).toThrow();
    for (const ok of ['https://fcp.example', 'http://localhost:3000', 'http://127.0.0.1'])
      expect(() => renderNodeInstaller({ fcpUrl: ok, release: FAKE })).not.toThrow();
  });

  test('runs nothing until its last line: a cut-off download defines main and stops', () => {
    const s = renderNodeInstaller({ fcpUrl: FCP, release: FAKE });
    expect(s.trimEnd().endsWith('main "$@"')).toBe(true);
    const body = s.slice(s.indexOf('main() {'));
    // Every command sits inside main: only the definition and the call are top level.
    expect(s.slice(0, s.indexOf('main() {'))).not.toMatch(/^(apt-get|curl|tar|ansible)/m);
    expect(body).toContain('apt-get');
  });
});

/**
 * Each key of the role's applied report (NodeAppliedReport), with the first
 * role release that sends it. A node installed with one line runs the pinned
 * release, so a key FCP reads, and may gate on, must be one that release sends:
 * `nodeResolver` is the resolver gate (convex/nodeResolver.ts). A new key in
 * the contract lands here with its release, and the pin follows.
 */
const REPORT_KEY_SINCE: Record<string, string> = {
  appliedRevision: '2.0.0',
  nodeStarted: '2.0.0',
  caddy: '2.0.0',
  firewall: '2.0.0',
  egressWarp: '2.0.0',
  routerPortsFree: '2.0.0',
  nodeResolver: '2.1.0',
};
const versionParts = (v: string) => v.split('.').map(Number);
const atLeast = (v: string, min: string) => {
  const [a, b] = [versionParts(v), versionParts(min)];
  for (let i = 0; i < 3; i++) if (a[i] !== b[i]) return a[i]! > b[i]!;
  return true;
};

describe('the pinned release and the applied report', () => {
  test('every report key is listed with the release that first sends it', () => {
    expect(Object.keys(NodeAppliedReport.shape).sort()).toEqual(
      Object.keys(REPORT_KEY_SINCE).sort(),
    );
  });

  test('the pinned release sends every report key FCP reads', () => {
    if (!nodeRoleReleasePinned(NODE_ROLE_RELEASE)) return;
    const behind = Object.entries(REPORT_KEY_SINCE)
      .filter(([, since]) => !atLeast(NODE_ROLE_RELEASE.version, since))
      .map(([key, since]) => `${key} (role ${since})`);
    expect(behind).toEqual([]);
  });

  test('the comparison', () => {
    expect(atLeast('2.1.0', '2.1.0')).toBe(true);
    expect(atLeast('2.10.0', '2.9.3')).toBe(true);
    expect(atLeast('2.0.1', '2.1.0')).toBe(false);
    expect(atLeast('3.0.0', '2.99.99')).toBe(true);
  });
});

describe('running it', () => {
  const unpinned = renderNodeInstaller({ fcpUrl: FCP, release: { version: '', sha256: '' } });
  const pinned = renderNodeInstaller({ fcpUrl: FCP, release: FAKE });

  test('it parses as POSIX sh', () => {
    const r = spawnSync('sh', ['-n'], { input: pinned, encoding: 'utf8' });
    expect(r.status).toBe(0);
  });

  test('it takes exactly one install code', () => {
    expect(run(pinned, []).out).toContain('Give it the install code');
    expect(run(pinned, [CODE, 'extra']).status).toBe(1);
    const bad = run(pinned, ['not-a-code']);
    expect(bad.status).toBe(1);
    expect(bad.out).toContain('That is not an install code');
  });

  test('with no release pinned it stops with a plain sentence, never printing the code', () => {
    const r = run(unpinned, [CODE]);
    expect(r.status).toBe(1);
    expect(r.out).toContain(
      'This FCP has no node role release pinned yet. Use With Ansible in FCP.',
    );
    expect(r.out).not.toContain(CODE);
  });

  test('it refuses anything but Debian 12 or 13', () => {
    for (const body of ['ID=ubuntu\nVERSION_ID="24.04"\n', 'ID=debian\nVERSION_ID="11"\n']) {
      const r = run(pinned, [CODE], { FCP_INSTALL_OS_RELEASE: osRelease('os', body) });
      expect(r.status).toBe(1);
      expect(r.out).toContain('Debian 12 or 13 only');
    }
    const missing = run(pinned, [CODE], { FCP_INSTALL_OS_RELEASE: join(dir, 'absent') });
    expect(missing.out).toContain('Debian 12 or 13 only');
  });

  test.skipIf(process.getuid?.() === 0)('it refuses to run as anyone but root', () => {
    for (const v of ['12', '13']) {
      const r = run(pinned, [CODE.toLowerCase()], {
        FCP_INSTALL_OS_RELEASE: osRelease(`debian${v}`, `ID=debian\nVERSION_ID="${v}"\n`),
      });
      expect(r.status).toBe(1);
      expect(r.out).toContain('Run it as root');
      expect(r.out).not.toContain(CODE);
    }
  });
});
