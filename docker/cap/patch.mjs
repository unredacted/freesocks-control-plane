import { readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { posix } from 'node:path';

// Cap privacy overlay. Fails the image build closed when upstream changes
// anything the overlay relies on, and only then. Until Nov 2026 this pinned the
// sha256 of the two whole event modules, so every Cap release that touched
// src/events/index.js for any reason (a log string, the store's query wiring)
// failed CI and waited for a hand re-pin. The checks below name what the
// overlay actually needs instead; tests/cap/migration.mjs (CI's
// `test:integration:cap`) then proves the result against real traffic: no
// event row in DuckDB, no listener fired, no visitor data in Valkey.

const fail = (why) => {
  throw new Error(`Cap privacy overlay needs review: ${why}`);
};
const sources = readdirSync('src', { recursive: true })
  .filter((p) => p.endsWith('.js'))
  .map((p) => ({ path: `src/${p}`, text: readFileSync(`src/${p}`, 'utf8') }));

// 1. The event recorder: the one function every request event passes through.
const path = 'src/events/index.js';
const events = readFileSync(path, 'utf8');
const heads = [...events.matchAll(/^export (?:async )?function recordEvent\s*\(/gm)];
if (heads.length !== 1) fail('recordEvent not found exactly once in src/events/index.js');
const start = heads[0].index;
const end = events.indexOf('\nexport ', start + 1);
if (end < 0) fail('nothing follows recordEvent in src/events/index.js');
// No events reach DuckDB, live-event listeners or webhook delivery. Merely
// setting ipMode=none would still store UA, language, fingerprint and timing.
const patched =
  events.slice(0, start) + 'export function recordEvent() { return null; }\n' + events.slice(end);

// 2. With the recorder gone, nothing else in the module may feed the event
// buffer, the store, or the per-event listeners (webhooks subscribe there).
// flush() may still call store.insert: it only drains the buffer, which only
// the recorder filled.
const flushStart = patched.indexOf('export async function flush() {');
const flushEnd = patched.indexOf('\nexport ', flushStart + 1);
if (flushStart < 0 || flushEnd < 0) fail('flush() not found in src/events/index.js');
const outsideFlush = patched.slice(0, flushStart) + patched.slice(flushEnd);
for (const [what, pattern] of [
  [
    'the event buffer is filled',
    /\bbuffer\s*\.\s*(push|unshift|splice)\s*\(|\bbuffer\s*=(?!=)(?!\s*(?:\[\];|batch\b))/,
  ],
  ['the event store is written', /\.\s*insert\s*\(/],
  ['event listeners are called', /\bof\s+listeners\b|\blisteners\s*\.\s*forEach\b/],
]) {
  if (pattern.test(outsideFlush)) fail(`src/events/index.js: ${what} outside recordEvent/flush`);
}

// 3. Nothing outside the event module writes events into the store directly.
// The store backends define insert(); everyone else must go through recordEvent.
// (src/events/ holds the backends; index.js is covered by check 2.)
for (const { path: p, text } of sources) {
  if (p.startsWith('src/events/') || p === 'src/workers/event-store.js') continue;
  if (/\.\s*insert\s*\(/.test(text)) fail(`${p} writes to a store directly (.insert)`);
}

// 4. The replacement context module must export every name upstream imports
// from it; a missing export would otherwise only fail when Cap starts.
const context = readFileSync(new URL('./context.mjs', import.meta.url), 'utf8');
const provided = new Set(
  [...context.matchAll(/export\s+(?:async\s+)?(?:function|const|let)\s+([\w$]+)/g)].map(
    (m) => m[1],
  ),
);
for (const { path: p, text } of sources) {
  for (const m of text.matchAll(/import\s*([^'";]*?)\s*from\s*["']([^"']+)["']/g)) {
    const target = posix.join(posix.dirname(p), m[2]);
    if (target !== 'src/events/context.js') continue;
    const named = /^\{([^}]*)\}$/.exec(m[1].trim());
    if (!named) fail(`${p} imports events/context.js other than by name`);
    for (const name of named[1].split(',').map((s) => s.trim().split(/\s+as\s+/)[0])) {
      if (name && !provided.has(name)) fail(`${p} imports ${name} from events/context.js`);
    }
  }
}

writeFileSync(path, patched);
writeFileSync('src/events/context.js', context);
