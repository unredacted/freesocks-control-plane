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
//
// Every check reads code only: codeOnly() blanks comments and the contents of
// string, template and regex literals (same length, so indexes line up with
// the source), so a log message or comment can neither fail nor fool a check.

const fail = (why) => {
  throw new Error(`Cap privacy overlay needs review: ${why}`);
};

const REGEX_AFTER_WORD = /^(return|typeof|case|do|else|in|of|new|delete|void|throw|yield|await)$/;
function codeOnly(src) {
  const out = src.split('');
  const n = src.length;
  const blank = (a, b) => {
    for (let k = a; k < b; k++) if (out[k] !== '\n') out[k] = ' ';
  };
  const holes = []; // open-brace depth inside each enclosing template `${`
  let last = ''; // last code token, to tell a regex literal from division
  let i = 0;
  const template = () => {
    const s = i;
    while (i < n) {
      if (src[i] === '\\') {
        i += 2;
      } else if (src[i] === '`') {
        blank(s, i);
        i++;
        last = 'x';
        return;
      } else if (src[i] === '$' && src[i + 1] === '{') {
        blank(s, i);
        i += 2;
        holes.push(0);
        last = '{';
        return;
      } else {
        i++;
      }
    }
    blank(s, n);
  };
  while (i < n) {
    const c = src[i];
    const d = src[i + 1];
    if (c === '/' && d === '/') {
      const e = src.indexOf('\n', i);
      blank(i, e < 0 ? n : e);
      i = e < 0 ? n : e;
    } else if (c === '/' && d === '*') {
      const e = src.indexOf('*/', i + 2);
      blank(i, e < 0 ? n : e + 2);
      i = e < 0 ? n : e + 2;
    } else if (c === '"' || c === "'") {
      let j = i + 1;
      while (j < n && src[j] !== c && src[j] !== '\n') j += src[j] === '\\' ? 2 : 1;
      blank(i + 1, j);
      i = j + 1;
      last = 'x';
    } else if (c === '`') {
      i++;
      template();
    } else if (
      c === '/' &&
      (/^[(,=:[!&|?{};+\-*%<>~^]?$/.test(last) || REGEX_AFTER_WORD.test(last))
    ) {
      let j = i + 1;
      let inClass = false;
      while (j < n && src[j] !== '\n') {
        if (src[j] === '\\') j++;
        else if (src[j] === '[') inClass = true;
        else if (src[j] === ']') inClass = false;
        else if (src[j] === '/' && !inClass) break;
        j++;
      }
      blank(i + 1, j);
      i = j + 1;
      while (/[a-z]/i.test(src[i] ?? '')) i++;
      last = 'x';
    } else if (c === '}' && holes.length && holes.at(-1) === 0) {
      holes.pop();
      i++;
      template();
    } else if (/\s/.test(c)) {
      i++;
    } else if (/[\w$]/.test(c)) {
      const s = i;
      while (i < n && /[\w$]/.test(src[i])) i++;
      last = src.slice(s, i);
    } else {
      if (holes.length && c === '{') holes[holes.length - 1]++;
      if (holes.length && c === '}') holes[holes.length - 1]--;
      last = c;
      i++;
    }
  }
  return out.join('');
}

// Index of the bracket closing the one at `open`, in code from codeOnly().
function closing(code, open) {
  const pairs = { '(': ')', '[': ']', '{': '}' };
  const stack = [];
  for (let i = open; i < code.length; i++) {
    if (pairs[code[i]]) {
      stack.push(pairs[code[i]]);
    } else if (code[i] === stack.at(-1)) {
      stack.pop();
      if (stack.length === 0) return i;
    }
  }
  return fail('unbalanced brackets in src/events/index.js');
}

// The one top-level `export [async] function <name>(...) {...}`.
function exportedFunction(code, name) {
  const heads = [
    ...code.matchAll(new RegExp(`^export\\s+(async\\s+)?function\\s+${name}\\s*\\(`, 'gm')),
  ];
  if (heads.length !== 1) fail(`${name} not found exactly once in src/events/index.js`);
  const params = closing(code, heads[0].index + heads[0][0].length - 1);
  const body = params + 1 + code.slice(params + 1).search(/\S/);
  if (code[body] !== '{') fail(`${name} in src/events/index.js has no function body`);
  return { start: heads[0].index, body, end: closing(code, body) + 1, async: !!heads[0][1] };
}

const sources = readdirSync('src', { recursive: true })
  .filter((p) => p.endsWith('.js'))
  .map((p) => {
    const text = readFileSync(`src/${p}`, 'utf8');
    return { path: `src/${p}`, text, code: codeOnly(text) };
  });

// 1. The event recorder: the one function every request event passes through.
// Replaced exactly (its own braces), keeping async if upstream made it async.
// No events reach DuckDB, live-event listeners or webhook delivery. Merely
// setting ipMode=none would still store UA, language, fingerprint and timing.
const path = 'src/events/index.js';
const events = readFileSync(path, 'utf8');
const recorder = exportedFunction(codeOnly(events), 'recordEvent');
const patched =
  events.slice(0, recorder.start) +
  `export ${recorder.async ? 'async ' : ''}function recordEvent() { return null; }` +
  events.slice(recorder.end);

// 2. With the recorder gone, nothing in the module may feed the event buffer,
// the store, or the per-event listeners (webhooks subscribe there). flush() is
// held to the drain it does today: take the buffer as `batch`, insert `batch`
// (or a `part` of it when salvaging), put a failed batch back.
const code = codeOnly(patched);
const flush = exportedFunction(code, 'flush');
const inFlush = (i) => i > flush.body && i < flush.end;
if (!/\bconst\s+batch\s*=\s*buffer\s*;/.test(code.slice(flush.body, flush.end))) {
  fail('flush() no longer drains the buffer');
}
for (const m of code.matchAll(/\.\s*insert\s*\(/g)) {
  const open = m.index + m[0].length - 1;
  const arg = code.slice(open + 1, closing(code, open)).trim();
  if (!inFlush(m.index) || !/^(batch|part)$/.test(arg)) {
    fail(`src/events/index.js writes the store with ${arg || 'nothing'} outside flush's drain`);
  }
}
for (const m of code.matchAll(/\bbuffer\b/g)) {
  const before = code.slice(0, m.index);
  const after = code.slice(m.index + m[0].length);
  const value = /^\s*=(?!=)\s*([^;\n]*)/.exec(after)?.[1].trim();
  const ok =
    /^\s*\.\s*length\b/.test(after) ||
    /\bconst\s+batch\s*=\s*$/.test(before) ||
    value === '[]' ||
    (inFlush(m.index) && value === 'batch.concat(buffer)') ||
    (inFlush(m.index) && /\bbuffer\s*=\s*batch\s*\.\s*concat\s*\(\s*$/.test(before));
  if (!ok) fail('src/events/index.js uses the event buffer other than to drain it');
}
for (const m of code.matchAll(/\blisteners\b/g)) {
  const declared = /\bconst\s+$/.test(code.slice(0, m.index));
  const managed = /^\s*\.\s*(add|delete)\s*\(\s*fn\s*\)/.test(code.slice(m.index + m[0].length));
  if (!declared && !managed) fail('src/events/index.js reaches the per-event listeners');
}

// 3. No other module writes to a store directly: every event goes through
// recordEvent. (The store backends define insert(); none calls it.)
for (const { path: p, code: c } of sources) {
  if (p !== path && /\.\s*insert\s*\(/.test(c)) fail(`${p} writes to a store directly (.insert)`);
}

// 4. The replacement context module must export every name upstream takes
// from it, by static import or re-export. A dynamic or namespace import could
// reach any name, so either one needs a review.
const context = readFileSync(new URL('./context.mjs', import.meta.url), 'utf8');
const provided = new Set(
  [...context.matchAll(/export\s+(?:async\s+)?(?:function|const|let)\s+([\w$]+)/g)].map(
    (m) => m[1],
  ),
);
const specifier = (text, quote) => text.slice(quote + 1, text.indexOf(text[quote], quote + 1));
const isContext = (p, spec) => posix.join(posix.dirname(p), spec) === 'src/events/context.js';
for (const { path: p, text, code: c } of sources) {
  for (const m of c.matchAll(/\b(import|export)\s*([\w$\s{},*]*?)\s*from\s*(["'])/g)) {
    if (!isContext(p, specifier(text, m.index + m[0].length - 1))) continue;
    const named = /^\{([^}]*)\}$/.exec(m[2].trim());
    if (!named) fail(`${p} takes events/context.js other than by name`);
    for (const name of named[1].split(',').map((s) => s.trim().split(/\s+as\s+/)[0])) {
      if (name && !provided.has(name)) fail(`${p} imports ${name} from events/context.js`);
    }
  }
  for (const m of c.matchAll(/\bimport\s*\(\s*(["'`])/g)) {
    if (isContext(p, specifier(text, m.index + m[0].length - 1))) {
      fail(`${p} imports events/context.js dynamically`);
    }
  }
}

writeFileSync(path, patched);
writeFileSync('src/events/context.js', context);
