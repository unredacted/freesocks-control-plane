import { readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { posix } from 'node:path';

// Cap privacy overlay. Fails the image build closed when upstream changes
// anything the overlay relies on, and only then. Until Nov 2026 this pinned the
// sha256 of the two whole event modules, so every Cap release that touched
// src/events/index.js for any reason (a log string, the store's query wiring)
// failed CI and waited for a hand re-pin. The checks below name what the
// overlay actually needs instead; tests/cap/migration.mjs (CI's
// `test:integration:cap`) then proves the result against real traffic: no
// event row in DuckDB, no listener fired, no visitor data in Valkey, no device
// trait in the signals a solving browser posts.
//
// What the overlay does, in order: (1-3) no request event is ever recorded,
// (4) the request context carries no visitor data, (5) account protection
// stays off whatever the dashboard says, (6) the browser signal script loses
// every device trait, (7) nothing calls home while start.mjs sets
// CAP_UPDATE_CHECK=off.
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
function closing(code, open, file = 'src/events/index.js') {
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
  return fail(`unbalanced brackets in ${file}`);
}

// The one top-level `export [async] function <name>(...) {...}`.
function exportedFunction(code, name, file = 'src/events/index.js') {
  const heads = [
    ...code.matchAll(new RegExp(`^export\\s+(async\\s+)?function\\s+${name}\\s*\\(`, 'gm')),
  ];
  if (heads.length !== 1) fail(`${name} not found exactly once in ${file}`);
  const params = closing(code, heads[0].index + heads[0][0].length - 1, file);
  const body = params + 1 + code.slice(params + 1).search(/\S/);
  if (code[body] !== '{') fail(`${name} in ${file} has no function body`);
  return { start: heads[0].index, body, end: closing(code, body, file) + 1, async: !!heads[0][1] };
}

const sources = readdirSync('src', { recursive: true })
  .filter((p) => p.endsWith('.js'))
  .map((p) => {
    const text = readFileSync(`src/${p}`, 'utf8');
    return { path: `src/${p}`, text, code: codeOnly(text) };
  });

// 1. The event recorder and the writer behind it. recordEvent is the one
// function every request event passes through; flush is the one function that
// writes buffered events to the store. Both are replaced exactly (their own
// braces), keeping async if upstream made them async. No events reach DuckDB,
// live-event listeners or webhook delivery. Merely setting ipMode=none would
// still store UA, language, fingerprint and timing. flush used to be kept and
// held to the shape of its drain; Cap 4.1.0 gave it a row-by-row salvage path,
// and an empty function needs no shape.
const path = 'src/events/index.js';
const events = readFileSync(path, 'utf8');
const eventsCode = codeOnly(events);
const inert = { recordEvent: '{ return null; }', flush: '{}' };
let patched = events;
for (const fn of Object.keys(inert)
  .map((name) => ({ name, ...exportedFunction(eventsCode, name) }))
  .sort((a, b) => b.start - a.start)) {
  patched =
    patched.slice(0, fn.start) +
    `export ${fn.async ? 'async ' : ''}function ${fn.name}() ${inert[fn.name]}` +
    patched.slice(fn.end);
}

// 2. With both gone, nothing left in the module may write an event row, fill
// the event buffer or reach the per-event listeners (webhooks subscribe
// there). The buffer may only be declared empty and measured. The module may
// call the store only in the ways reviewed for 4.1.0: none of them adds a row
// of visitor data (insertRollups imports Cap 3's hourly counts; replaceIps
// rewrites the address of rows already stored, and the table holds none).
const code = codeOnly(patched);
if (/\.\s*insert\s*\(/.test(code)) fail(`${path} still writes event rows to the store`);
for (const m of code.matchAll(/\bbuffer\b/g)) {
  const after = code.slice(m.index + m[0].length);
  const declared = /\blet\s+$/.test(code.slice(0, m.index)) && /^\s*=\s*\[\s*\]\s*;/.test(after);
  if (!declared && !/^\s*\.\s*length\b/.test(after)) {
    fail(`${path} uses the event buffer other than to measure it`);
  }
}
for (const m of code.matchAll(/\blisteners\b/g)) {
  const declared = /\bconst\s+$/.test(code.slice(0, m.index));
  const managed = /^\s*\.\s*(add|delete)\s*\(\s*fn\s*\)/.test(code.slice(m.index + m[0].length));
  if (!declared && !managed) fail(`${path} reaches the per-event listeners`);
}
const STORE_USES = new Set([
  'close',
  'dialect',
  'info',
  'insertRollups',
  'kind',
  'prune',
  'queries',
  'query',
  'replaceIps',
  'setRetention',
]);
for (const m of code.matchAll(/\b(?:store|target)\s*\??\.\s*([\w$]+)/g)) {
  if (!STORE_USES.has(m[1])) fail(`${path} uses the store's ${m[1]}, which has not been reviewed`);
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

// 5. Account protection (Cap 4.1.0, off by default, a per-project dashboard
// toggle). Turned on, a solve stores the visitor's user agent, browser details
// and a device hash with the token, and the site's backend can then file
// logins per account, address and device. Every reader of the toggle goes
// through accountConfig(), so that one function is wrapped: whatever is
// saved, it answers "off".
const policyPath = 'src/account/policy.js';
const policy = readFileSync(policyPath, 'utf8');
const accountConfig = exportedFunction(codeOnly(policy), 'accountConfig', policyPath);
if (accountConfig.async) fail(`accountConfig in ${policyPath} became async`);
const policyPatched =
  policy.slice(0, accountConfig.start) +
  policy
    .slice(accountConfig.start, accountConfig.body)
    .replace(/^export\s+function\s+accountConfig\b/, 'function upstreamAccountConfig') +
  policy.slice(accountConfig.body) +
  '\nexport function accountConfig(keyConfig) {\n' +
  '  return { ...upstreamAccountConfig(keyConfig), enabled: false };\n}\n';
if (!/^function upstreamAccountConfig\b/m.test(codeOnly(policyPatched))) {
  fail(`accountConfig in ${policyPath} could not be wrapped`);
}

// 6. Browser signals (capjs-core 0.1.24). The instrumentation script the
// server hands to every solving browser now carries a second script, a table
// of named collectors, and posts back what they return. Some tell a real
// browser from an automated one; the rest are device traits (installed fonts,
// graphics limits, math results, languages, time zone, memory, CPU count) that
// the server joins into a device fingerprint. The table is cut down to the
// first kind, so those traits are neither collected nor posted and the server
// has nothing to build its fingerprint from. Every name must be sorted into
// one list or the other: a signal upstream adds needs a review. The server
// fails a solve that lacks a signal it requires, so each of those must be one
// that is kept. (The automated-browser probe that predates the table is not
// touched: what it posts is read in memory and never stored.)
const SIGNALS_KEPT = [
  'attackGlobals',
  'automationMarkers',
  'createElementOverride',
  'eventIsTrusted',
  'frameWebdriver',
  'getterToStringTrap',
  'languagesWritable',
  'mathRandom',
  'mimeTypePrototypes',
  'navigatorMethodNames',
  'nodeProcess',
  'pluginPrototypes',
  'strippedBrowser',
  'userAgent',
];
const SIGNALS_DROPPED = [
  'cssTrigonometry',
  'deviceMemory',
  'fontList',
  'hardwareConcurrency',
  'instanceOverrides',
  'intlLocale',
  'languages',
  'mathResults',
  'monochromeDepth',
  'nanSignByte',
  'oscpu',
  'pdfViewerEnabled',
  'platform',
  'radioFontFamily',
  'timezone',
  'touchSupport',
  'vendor',
  'vendorGlobals',
  'webgl2Limits',
  'webglRenderer',
];
const core = 'node_modules/capjs-core/src';
const signalsPath = `${core}/signals.js`;
const literal = /^export const SIGNALS =\s*(".*");?\s*$/s.exec(readFileSync(signalsPath, 'utf8'));
let script;
try {
  script = JSON.parse(literal[1]);
} catch {
  fail(`${signalsPath} is no longer one string holding the browser signal script`);
}
// The collector table: the one object literal of `name: function` pairs that
// lists mathRandom, and the script's only Object.entries() walks it.
const collectorTables = (source) =>
  [...source.matchAll(/([\w$]+)=\{((?:[\w$]+:[\w$]+,?)+)\}/g)].filter((m) =>
    /(^|,)mathRandom:/.test(m[2]),
  );
const tables = collectorTables(script);
if (tables.length !== 1) fail(`${signalsPath} no longer has one table of signal collectors`);
const [table] = tables;
const walks = [...script.matchAll(/Object\.entries\(([\w$]+)\)/g)];
if (walks.length !== 1 || walks[0][1] !== table[1]) {
  fail(`${signalsPath} runs signal collectors other than through its table`);
}
const collectors = table[2].split(',').map((pair) => pair.split(':'));
for (const [name] of collectors) {
  if (!SIGNALS_KEPT.includes(name) && !SIGNALS_DROPPED.includes(name)) {
    fail(`${signalsPath} collects a browser signal that has not been reviewed: ${name}`);
  }
}
const required = /\bconst\s+SIGNAL_REQUIRED\s*=\s*\[([^\]]*)\]/.exec(
  readFileSync(`${core}/detect.js`, 'utf8'),
);
if (!required) fail(`${core}/detect.js no longer lists the signals a solve requires`);
for (const [, name] of required[1].matchAll(/["']([\w$]+)["']/g)) {
  if (!SIGNALS_KEPT.includes(name) || !collectors.some(([kept]) => kept === name)) {
    fail(`${core}/detect.js requires the browser signal ${name}, which the overlay does not keep`);
  }
}
const kept = collectors.filter(([name]) => SIGNALS_KEPT.includes(name));
const trimmed =
  script.slice(0, table.index) +
  `${table[1]}={${kept.map((pair) => pair.join(':')).join(',')}}` +
  script.slice(table.index + table[0].length);
const left = collectorTables(trimmed);
if (
  left.length !== 1 ||
  left[0][2].split(',').some((pair) => !SIGNALS_KEPT.includes(pair.split(':')[0]))
) {
  fail(`${signalsPath} still collects a dropped browser signal`);
}

// 7. Cap calls home (updates.trycap.dev) from two modules only: the update
// check and, from 4.1.1, the error reports. start.mjs sets CAP_UPDATE_CHECK=off;
// each sender must stand down on it before anything else, and no other module
// may name the host.
const HOME = 'updates.trycap.dev';
const senders = { 'src/update-check.js': null, 'src/error-reports.js': null };
for (const { path: p, text, code: c } of sources) {
  if (p in senders) senders[p] = c;
  else if (text.includes(HOME)) fail(`${p} calls ${HOME}, which has not been reviewed`);
}
const offSwitch = /\(\s*\)\s*=>\s*falsy\s*\(\s*process\.env\.CAP_UPDATE_CHECK\s*\)/;
const firstStatement = (c, name, file) => {
  const fn = exportedFunction(c, name, file);
  return c.slice(fn.body + 1, fn.end).trimStart();
};
const updates = senders['src/update-check.js'];
const reports = senders['src/error-reports.js'];
if (!updates || !reports) fail('the update check or the error reports moved out of src/');
if (!new RegExp(`\\bconst\\s+envDisabled\\s*=\\s*${offSwitch.source.slice(0)}`).test(updates)) {
  fail('src/update-check.js no longer reads CAP_UPDATE_CHECK through envDisabled');
}
for (const name of ['sendUpdateCheck', 'sendPendingErrors']) {
  if (
    !/^if\s*\(\s*envDisabled\s*\(\s*\)\s*\)\s*return\b/.test(
      firstStatement(updates, name, 'src/update-check.js'),
    )
  ) {
    fail(`${name} in src/update-check.js no longer stands down when CAP_UPDATE_CHECK is off`);
  }
}
if (!new RegExp(`\\bconst\\s+errorReportsEnvDisabled\\s*=\\s*${offSwitch.source}`).test(reports)) {
  fail('src/error-reports.js no longer reads CAP_UPDATE_CHECK through errorReportsEnvDisabled');
}
if (
  !/\bconst\s+enabled\s*=\s*async\s*\(\s*\)\s*=>\s*\{\s*if\s*\(\s*errorReportsEnvDisabled\s*\(\s*\)\s*\)\s*return\s+false\b/.test(
    reports,
  )
) {
  fail('src/error-reports.js no longer stands down first when CAP_UPDATE_CHECK is off');
}
for (const name of ['reportError', 'sendErrorReports']) {
  const head = firstStatement(reports, name, 'src/error-reports.js');
  const guarded =
    /^if\s*\(\s*!\s*\(\s*await\s+enabled\s*\(\s*\)\s*\)\s*\)\s*return\b/.test(head) ||
    /^try\s*\{\s*if\s*\(\s*!\s*\(\s*await\s+enabled\s*\(\s*\)\s*\)\s*\)\s*return\b/.test(head);
  if (!guarded) fail(`${name} in src/error-reports.js no longer checks enabled() first`);
}

writeFileSync(path, patched);
writeFileSync('src/events/context.js', context);
writeFileSync(policyPath, policyPatched);
writeFileSync(signalsPath, `export const SIGNALS = ${JSON.stringify(trimmed)};\n`);
