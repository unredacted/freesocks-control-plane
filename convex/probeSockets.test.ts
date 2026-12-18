// @vitest-environment node
/**
 * The probes and the server-name checks run in the V8 isolate; only FCP's own
 * sockets stay in Node (probeSockets.ts, and the origin probe's
 * edgeOriginProbeOps.ts). The bundle check refuses a `node:*` import in V8
 * code, but not a Node global (`Buffer`), and vitest defines those globals in
 * every environment, so the tests alone would not notice one: this reads the
 * source. It also keeps the Node side free of third-party packages, through
 * every local file it imports (a type-only import bundles nothing and is not
 * followed; `bun run convex:bundle-check` bundles the real thing).
 */
import { existsSync, readFileSync, statSync } from 'node:fs';
import { dirname, join, normalize } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, test } from 'vitest';

const CONVEX = fileURLToPath(new URL('.', import.meta.url));

const V8_EXECUTORS = [
  'probeOps.ts',
  'sniHuntOps.ts',
  'sniQualifyOps.ts',
  'sniRouterChecks.ts',
  'sniTransportOps.ts',
  'sniVantageOps.ts',
];
const NODE_SOCKETS = ['probeSockets.ts', 'edgeOriginProbeOps.ts'];

const code = (file: string) =>
  readFileSync(file, 'utf8')
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/(^|[^:])\/\/.*$/gm, '$1');

const IMPORT =
  /(?:^|\n)\s*(?:import|export)\s(?!type\s)[^'"]*?from\s*['"]([^'"]+)['"]|import\(\s*['"]([^'"]+)['"]\s*\)/g;

function resolveLocal(from: string, spec: string): string | null {
  const p = normalize(join(dirname(from), spec));
  for (const c of [p, `${p}.ts`, join(p, 'index.ts')])
    if (c.endsWith('.ts') && existsSync(c) && statSync(c).isFile()) return c;
  return null;
}

/** Every package reached from `entry` through local imports. */
function packagesFrom(entry: string): Set<string> {
  const seen = new Set<string>();
  const out = new Set<string>();
  const queue = [join(CONVEX, entry)];
  while (queue.length) {
    const file = queue.pop()!;
    if (seen.has(file)) continue;
    seen.add(file);
    for (const m of code(file).matchAll(IMPORT)) {
      const spec = m[1] ?? m[2]!;
      if (spec.startsWith('.')) {
        const local = resolveLocal(file, spec);
        if (local) queue.push(local);
      } else if (!spec.startsWith('node:')) {
        const parts = spec.split('/');
        out.add(spec.startsWith('@') ? parts.slice(0, 2).join('/') : parts[0]!);
      }
    }
  }
  return out;
}

describe('probes and server-name checks: V8, with Node only for sockets', () => {
  test.each(V8_EXECUTORS)('%s runs in V8 and uses no Node global', (file) => {
    const src = code(join(CONVEX, file));
    expect(src).not.toMatch(/^\s*['"]use node['"]/);
    expect(src).not.toMatch(/\bfrom\s*['"]node:/);
    expect(src).not.toMatch(/\b(Buffer|require|__dirname|process\.(versions|binding))\b/);
  });

  test.each(NODE_SOCKETS)('%s reaches no third-party package', (file) => {
    expect([...packagesFrom(file)].filter((p) => p !== 'convex')).toEqual([]);
  });

  test('the scan follows local imports', () => {
    expect(packagesFrom('sniHuntOps.ts').has('globalping')).toBe(true);
    expect(packagesFrom('sniHuntOps.ts').has('tldts')).toBe(true);
  });
});
