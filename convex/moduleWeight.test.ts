// @vitest-environment node
/**
 * How much work a module does when it loads, for the modules every member request reaches.
 *
 * Convex evaluates a function's whole module graph in a fresh context on every call, so
 * whatever those modules build at load (a zod schema, a table derived from one) is paid
 * for by every call, used or not. On prod in December 2026 a query that read one document
 * took about 100 ms of CPU because its graph built about 18,000 zod schemas on each call
 * (docs/convex-self-hosting.md "Module weight"). This test bundles each hot module the
 * way the Convex CLI does, evaluates it once in a fresh context and counts the zod
 * schemas built: a module over its budget fails here, before it reaches prod.
 *
 * Fixing a failure: build the schema on first use (`lazy` / `lazyRecord` in
 * convex/lib/lazy.ts), or import the constant or helper you need from a zod-free file
 * instead of a schema-heavy contract (see `serverTimings.ts`, `sniRules.ts`,
 * `privateDelivery.ts` in src/shared/contracts/).
 */
// esbuild is the bundler the Convex CLI itself depends on (pinned by `convex`).
import { build } from 'esbuild';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createContext, Script } from 'node:vm';
import { describe, expect, test } from 'vitest';

const CONVEX = fileURLToPath(new URL('.', import.meta.url));
const REPO = join(CONVEX, '..');

/**
 * Modules the subscription route and the member account pages call many times a second,
 * with the most zod schemas each may build at load (the delivery path itself, which builds
 * none, is held to that below). Measured at 291 (`edgeHostHides`), 756
 * (account, which also loads the billing processors) and 3,574 (`http.ts`, which every HTTP
 * request evaluates whole, including the request schemas its routes validate with) when
 * this test was written.
 */
const HOT_MODULES: Record<string, number> = {
  'edgeHostHides.ts': 500,
  'memberCountry.ts': 500,
  'rateLimits.ts': 500,
  'backends.ts': 500,
  'backendServers.ts': 500,
  'lifecycle.ts': 500,
  'account.ts': 1000,
  'http.ts': 4500,
};

/** zod's schema constructor; every schema built (and every method that copies one) runs it. */
const ZOD_INIT = 'function init(inst, def) {';

async function zodSchemasBuiltAtLoad(entry: string): Promise<number> {
  const out = await build({
    entryPoints: [join(CONVEX, entry)],
    bundle: true,
    write: false,
    format: 'cjs',
    platform: 'browser',
    mainFields: ['module', 'main'],
    conditions: ['convex', 'module'],
    target: 'esnext',
    logLevel: 'silent',
    metafile: true,
  });
  const code = out.outputFiles[0].text;
  const bundlesZod = Object.keys(out.metafile.inputs).some((p) => p.includes('node_modules/zod/'));
  if (!bundlesZod) return 0;
  // A zod upgrade that renames the constructor must fail loudly, never count zero.
  expect(code.includes(ZOD_INIT), `${entry}: zod's schema constructor not found`).toBe(true);
  const counted = code.replace(ZOD_INIT, `${ZOD_INIT}globalThis.__zodInits++;`);
  const quiet = { log() {}, warn() {}, error() {}, info() {}, debug() {} };
  const ctx = createContext({
    __zodInits: 0,
    console: quiet,
    process: { env: {} },
    TextEncoder,
    TextDecoder,
    URL,
    URLSearchParams,
    crypto: globalThis.crypto,
    atob,
    btoa,
    setTimeout,
    clearTimeout,
    Intl,
    structuredClone,
    queueMicrotask,
  });
  const module = { exports: {} };
  const run = new Script(`(function (module, exports, require) {${counted}\n})`, {
    filename: entry,
  }).runInContext(ctx) as (m: unknown, e: unknown, r: (id: string) => never) => void;
  run(module, module.exports, (id) => {
    throw new Error(`${entry}: unexpected require(${id})`);
  });
  return ctx.__zodInits as number;
}

/**
 * The modules a subscription fetch runs, many times a second. Each loads only what that
 * path uses: no zod at all, and none of these hubs, whose graphs reach most of the
 * backend (the backend registry and its adapters, the provider templates, the setup and
 * enrolment machinery). Measured on prod's Convex image in December 2026, a call into a
 * module that reached `nodeIntents.ts` cost about 12 ms of CPU locally (about 55 ms on
 * prod) against 0.8 ms for an empty module. A helper the delivery path needs from a hub
 * moves to a light module the hub re-exports (`lib/backend/nodeReads.ts`,
 * `lib/edges/relayReads.ts`, `lib/edges/providerFacts.ts` and others).
 */
const DELIVERY_PATH = [
  'deliveryContext.ts',
  'subscriptions.ts',
  'edgeRender.ts',
  'freedomDelivery.ts',
  'edgeLanes.ts',
  'edgeTrust.ts',
];
const HUBS = [
  'convex/nodeIntents.ts',
  'convex/relays.ts',
  'convex/relayListeners.ts',
  'convex/backendSetup.ts',
  'convex/lib/backends/registry.ts',
  'convex/lib/edges/providers/templates.ts',
  'convex/lib/edges/accountSettings.ts',
];

async function bundledInputs(entry: string): Promise<string[]> {
  const out = await build({
    entryPoints: [join(CONVEX, entry)],
    bundle: true,
    write: false,
    format: 'esm',
    platform: 'browser',
    mainFields: ['module', 'main'],
    conditions: ['convex', 'module'],
    target: 'esnext',
    logLevel: 'silent',
    metafile: true,
  });
  return Object.keys(out.metafile.inputs).map((p) => relative(REPO, join(process.cwd(), p)));
}

describe('module weight: the delivery path loads no zod and no hub', () => {
  for (const entry of DELIVERY_PATH) {
    test(`${entry}`, async () => {
      const inputs = await bundledInputs(entry);
      expect(inputs.filter((p) => p.includes('node_modules/zod/')).slice(0, 1)).toEqual([]);
      expect(inputs.filter((p) => HUBS.includes(p))).toEqual([]);
    }, 30_000);
  }
});

describe('module weight: what the hot modules build at load', () => {
  for (const [entry, budget] of Object.entries(HOT_MODULES)) {
    test(`${entry} builds at most ${budget} zod schemas at load`, async () => {
      expect(await zodSchemasBuiltAtLoad(entry)).toBeLessThanOrEqual(budget);
    }, 30_000);
  }
});

/**
 * Contracts with hundreds of schemas that the backend may use only for types, except in
 * the files listed (each with why). A value import from one of these makes every module
 * that reaches the importing file build the whole contract on every call. Request bodies
 * the routes validate with live in `serverRequests.ts` / `sniRequests.ts`, which the
 * backend imports instead.
 */
const HEAVY_CONTRACTS: Record<string, Record<string, string>> = {
  'src/shared/contracts/servers.ts': {},
  'src/shared/contracts/sni.ts': {},
  'src/shared/contracts/connectionModes.ts': {},
};

function backendFiles(dir: string): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir)) {
    const full = join(dir, name);
    if (statSync(full).isDirectory()) {
      if (name !== '_generated' && name !== 'node_modules') out.push(...backendFiles(full));
    } else if (name.endsWith('.ts') && !name.endsWith('.test.ts') && !name.endsWith('.d.ts')) {
      out.push(full);
    }
  }
  return out;
}

/** `import { a, type B } from '…'` statements whose bindings are not all type-only. */
const IMPORT = /import\s+(type\s+)?\{([^}]*)\}\s*from\s*['"]([^'"]+)['"]/g;

test('backend files import only types from the schema-heavy contracts', () => {
  const offenders: string[] = [];
  for (const file of backendFiles(CONVEX)) {
    const rel = relative(REPO, file);
    const src = readFileSync(file, 'utf8');
    for (const m of src.matchAll(IMPORT)) {
      const [, typeOnly, names, spec] = m;
      const contract = Object.keys(HEAVY_CONTRACTS).find((c) =>
        spec.endsWith(c.replace(/^src\//, '').replace(/\.ts$/, '')),
      );
      if (!contract || typeOnly) continue;
      const values = names
        .split(',')
        .map((n) => n.trim())
        .filter((n) => n && !n.startsWith('type '));
      if (values.length > 0 && !(rel in HEAVY_CONTRACTS[contract]))
        offenders.push(`${rel}: ${values.join(', ')} from ${contract}`);
    }
  }
  expect(offenders).toEqual([]);
});
