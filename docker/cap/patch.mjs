import { readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { posix } from 'node:path';

// Cap privacy overlay. Fails the image build closed when upstream changes
// anything the overlay relies on, and only then. Until Nov 2026 this pinned the
// sha256 of the two whole event modules, so every Cap release that touched
// src/events/index.js for any reason (a log string, the store's query wiring)
// failed CI and waited for a hand re-pin. The checks below name what the
// overlay actually needs instead; tests/cap/migration.mjs (CI's
// `test:integration:cap`) then proves the result against real traffic: event
// rows in DuckDB hold only the kept fields, no listener fired, no visitor data
// in Valkey, no device-trait collector in the signal script a solving browser
// is sent.
//
// What the overlay does, in order: (1-3) a request event is stored only as
// the hour, what happened, the failed checks, country and browser/OS families,
// (4) the request context carries no visitor data beyond the country Caddy
// hands it, (5) account protection
// stays off whatever the dashboard says, (6) the browser signal script loses
// every device trait, (7) nothing calls home while start.mjs sets
// CAP_UPDATE_CHECK=off, (8) whole-pixel text on Haiku and BSD desktops is not
// taken for an automated browser (a compatibility fix, not a privacy one),
// (9) the MCP feedback tool sends nothing, (10) Strict's page-watching
// settings become reports, so it works with the isolated frame, (11) the
// chromedriver bait is not planted in the isolated frame, where Cap's own scan
// takes it for an automated browser (compatibility, like 8), (12) the isolated
// frame waits until it can lay out text before Cap measures it (likewise).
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

// 1. The event recorder. recordEvent is the one function every request event
// passes through; it is replaced exactly (its own braces). The replacement
// rebuilds each event from the fields fcpEvent() (context.mjs) keeps: the
// hour, type, outcome, reason, failed checks, country, browser/OS families and
// a rounded solve time. Everything else Cap gathers (address, network, city,
// full user agent, language, time zone, device fingerprint, token, account)
// never reaches the buffer. It never calls the per-event listeners, so live
// events and webhook delivery stay off. Merely setting ipMode=none would still
// store UA, language, fingerprint and timing. flush (upstream, untouched)
// writes the buffer to the store.
const path = 'src/events/index.js';
const events = readFileSync(path, 'utf8');
const eventsCode = codeOnly(events);
// Module-level names the replacement relies on, as upstream declares them.
for (const name of ['buffer', 'dropped', 'settings']) {
  if (!new RegExp(`^let\\s+${name}\\s*=`, 'm').test(eventsCode)) {
    fail(`${path} no longer declares ${name} at module level`);
  }
}
for (const name of ['BUFFER_MAX', 'FLUSH_AT']) {
  if (!new RegExp(`^const\\s+${name}\\s*=`, 'm').test(eventsCode)) {
    fail(`${path} no longer declares ${name} at module level`);
  }
}
if (!/^import\s*\{[^}]*\bbufferEvents\b[^}]*\}\s*from\s*["']#platform["']/m.test(events)) {
  fail(`${path} no longer imports bufferEvents from #platform`);
}
if (!/^import\s*\{\s*normalizeEvent\s*\}\s*from\s*["']\.\/schema\.js["']/m.test(events)) {
  fail(`${path} no longer imports normalizeEvent from ./schema.js`);
}
exportedFunction(eventsCode, 'flush');
const recorder = exportedFunction(eventsCode, 'recordEvent');
if (recorder.async) fail(`recordEvent in ${path} became async`);
const RECORD = `export function recordEvent(raw) {
  if (!bufferEvents) return null;
  if (raw?.type === "challenge" && raw?.outcome === "pass" && !settings.logChallenges) return null;
  if (buffer.length >= BUFFER_MAX) {
    dropped++;
    return null;
  }
  buffer.push(normalizeEvent(fcpEvent(raw)));
  if (buffer.length >= FLUSH_AT) flush();
  return null;
}`;
const patched =
  'import { fcpEvent } from "./context.js";\n' +
  events.slice(0, recorder.start) +
  RECORD +
  events.slice(recorder.end);

// 2. Nothing else in the module may write an event row, fill the event buffer
// or reach the per-event listeners (webhooks subscribe there). Outside flush
// and the replacement recorder the buffer may only be declared empty and
// measured; only flush may insert into the store or ping it (flush only drains
// and requeues what the recorder put there). The module may call the store
// only in the ways reviewed for 4.1.1: insertRollups imports Cap 3's hourly
// counts; replaceIps rewrites the address of rows already stored, and the
// table holds none.
const code = codeOnly(patched);
const ownRange = (name) => {
  const fn = exportedFunction(code, name);
  return [fn.start, fn.end];
};
const inside = (i, ranges) => ranges.some(([a, b]) => i >= a && i < b);
const flushRange = ownRange('flush');
const recordRange = ownRange('recordEvent');
for (const m of code.matchAll(/\.\s*insert\s*\(/g)) {
  if (!inside(m.index, [flushRange])) fail(`${path} writes event rows outside flush`);
}
for (const m of code.matchAll(/\bbuffer\b/g)) {
  if (inside(m.index, [flushRange, recordRange])) continue;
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
const FLUSH_STORE_USES = new Set(['insert', 'ping', 'kind']);
for (const m of code.matchAll(/\b(?:store|target)\s*\??\.\s*([\w$]+)/g)) {
  if (STORE_USES.has(m[1])) continue;
  if (FLUSH_STORE_USES.has(m[1]) && inside(m.index, [flushRange])) continue;
  fail(`${path} uses the store's ${m[1]}, which has not been reviewed`);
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
//
// Kept from capjs-core 0.1.25 (Cap 4.1.2), reviewed from the image diff:
// pluginIntegrity asks whether navigator.plugins behaves like the browser's
// own list (it cannot be structured-cloned, item() wraps at 2^32, namedItem()
// and each MIME type point back at their plugin) and posts only the names of
// the tests that failed: an empty list in every real browser, null without a
// plugin list. requestInitReads hands new Request() a Proxy as its options and
// posts the option names the browser reads, in order (at most 40; no request
// is sent). That list is fixed by the browser's engine and build, the same
// for everyone on one version, so it says no more than the user agent we
// already keep. The server turns each into pass/fail checks
// (plugin_list_forged, request_init_order, request_init_engine,
// request_init_not_blink); neither feeds the device fingerprint, and the
// event recorder (1) stores only the names of failed checks.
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
  'pluginIntegrity',
  'pluginPrototypes',
  'requestInitReads',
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

// 7. Cap calls home (updates.trycap.dev) from three modules only: the update
// check, from 4.1.1 the error reports and from 4.1.2 the MCP feedback tool
// (9). start.mjs sets CAP_UPDATE_CHECK=off; the first two must stand down on it
// before anything else, and no other module may name the host.
const HOME = 'updates.trycap.dev';
const senders = {
  'src/update-check.js': null,
  'src/error-reports.js': null,
  'src/feedback.js': null,
};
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

// 9. The MCP feedback tool (Cap 4.1.2). Its send_feedback tool asks the AI
// agent on the other end to report anything about Cap, unasked, and posts the
// text, the agent's user agent, the Cap version and the install id to
// updates.trycap.dev (or CAP_FEEDBACK_URL). It does not read CAP_UPDATE_CHECK,
// so sendFeedback is replaced by one that sends nothing and answers "failed"
// (the tool then tells the agent Cap could not be reached). After the
// replacement the module may not fetch, and only the MCP server may call it.
const feedbackPath = 'src/feedback.js';
const feedback = readFileSync(feedbackPath, 'utf8');
const sendFeedback = exportedFunction(codeOnly(feedback), 'sendFeedback', feedbackPath);
if (!sendFeedback.async) fail(`sendFeedback in ${feedbackPath} is no longer async`);
const feedbackPatched =
  feedback.slice(0, sendFeedback.start) +
  'export async function sendFeedback() {\n  return "failed";\n}' +
  feedback.slice(sendFeedback.end);
if (/\b(fetch|XMLHttpRequest|WebSocket)\b/.test(codeOnly(feedbackPatched))) {
  fail(`${feedbackPath} still reaches out after sendFeedback is replaced`);
}
for (const { path: p, code: c } of sources) {
  if (p !== feedbackPath && p !== 'src/mcp.js' && /\bsendFeedback\b/.test(c)) {
    fail(`${p} sends feedback, which has not been reviewed`);
  }
}

// 8. Whole-pixel text on other desktops (capjs-core 0.1.25). The automated-
// browser check geometry_quantized blocks a browser whose test string measures
// a whole number of pixels in every font, unless the text is expected to be
// hinted: a Linux or ChromeOS user agent, or Chromium on Windows. Haiku and the
// BSDs hint text too, but their user agents (X11; Haiku / X11; FreeBSD ...) do
// not say Linux, so a real browser there is refused as automated. The excuse
// is widened to any X11 or Haiku user agent. A bot gains nothing: it could
// already claim Linux for the same excuse. Not a privacy change; it lives here
// because this is the one place the image is patched.
const detectPath = `${core}/detect.js`;
const detect = readFileSync(detectPath, 'utf8');
const hinted = [...codeOnly(detect).matchAll(/\bconst\s+hintedText\s*=/g)];
if (hinted.length !== 1) fail(`${detectPath} no longer has one hintedText rule`);
const hintedEnd = codeOnly(detect).indexOf(';', hinted[0].index);
const hintedRule = detect.slice(hinted[0].index, hintedEnd);
const LINUX_TEST = '/\\bLinux\\b/.test(ua)';
if (hintedRule.split(LINUX_TEST).length !== 2) {
  fail(`${detectPath}: the hintedText rule no longer tests the user agent for Linux once`);
}
const detectPatched =
  detect.slice(0, hinted[0].index) +
  hintedRule.replace(LINUX_TEST, '/\\b(?:Linux|X11|Haiku)\\b/.test(ua)') +
  detect.slice(hintedEnd);

// The signals an isolated frame raises on every solve, whose "block" action
// would refuse it (policy/signals.js applySignalPolicy blocks isolated_frame
// whenever an interaction signal is set to block).
const ISOLATED_SIGNALS = [
  'interaction_synthetic_clicks',
  'interaction_synthetic_keydowns',
  'isolated_frame',
  'bh_missing',
];
const SIGNALS_SOURCE = readFileSync('src/policy/signals.js', 'utf8');
for (const name of ISOLATED_SIGNALS) {
  if (!SIGNALS_SOURCE.includes(`"${name}"`))
    fail(`src/policy/signals.js no longer names the signal ${name}`);
}

// 10. Strict without page access. FCP's widget runs Cap's instrumentation in an
// isolated, opaque-origin frame (CAP_ISOLATE): a same-origin frame would give
// a tampered challenge (from a CDN or a bad image) the member page, the
// account number at sign-in included. An isolated frame sees no pointer or key
// input, so three settings refuse every solve: behavior scoring set to
// "block", automated-interaction blocking, and a "block" action on the
// signals an isolated frame always raises. The dashboard's Strict preset sets
// the first two. Every parse of a key's settings in cap.js goes through
// fcpIsolatedKeyConfig, which turns those into their reporting form, so
// Strict keeps its harder puzzle and its automated-browser block.
const capPath = 'src/cap.js';
const cap = readFileSync(capPath, 'utf8');
const capCode = codeOnly(cap);
const parses = [...capCode.matchAll(/\bconst\s+keyConfig\s*=\s*(JSON\.parse)\s*\(/g)];
if (parses.length !== 2) fail(`${capPath} no longer parses a key's settings in exactly two places`);
let capPatched = cap;
for (const m of parses.reverse()) {
  const open = m.index + m[0].length - 1;
  const end = closing(capCode, open, capPath) + 1;
  const call = m.index + m[0].indexOf('JSON.parse');
  capPatched =
    capPatched.slice(0, call) +
    `fcpIsolatedKeyConfig(${capPatched.slice(call, end)})` +
    capPatched.slice(end);
}
if (/\bfunction\s+fcpIsolatedKeyConfig\b/.test(capCode))
  fail(`${capPath} already names fcpIsolatedKeyConfig`);
capPatched += `
function fcpIsolatedKeyConfig(config) {
  if (!config || typeof config !== "object") return config;
  const out = { ...config, blockAutomatedInteractions: false };
  if (out.behavior === "block") out.behavior = "report";
  if (out.signalActions && typeof out.signalActions === "object") {
    out.signalActions = { ...out.signalActions };
    for (const name of ${JSON.stringify(ISOLATED_SIGNALS)})
      if (out.signalActions[name] === "block") out.signalActions[name] = "report";
  }
  return out;
}
`;
// Only cap.js (and the dashboard's settings routes in server.js) may read the
// two settings, and only cap.js may apply the signal actions.
for (const { path: p, code: c } of sources) {
  if (p === capPath || p === 'src/server.js') continue;
  if (/\bblockAutomatedInteractions\b|\bbehaviorStrict\b/.test(c)) {
    fail(`${p} reads a key's interaction or behavior settings, which has not been reviewed`);
  }
  if (p !== 'src/policy/signals.js' && /\bapplySignalPolicy\s*\(/.test(c)) {
    fail(`${p} applies the signal actions, which has not been reviewed`);
  }
}

// 11. The chromedriver bait (capjs-core of Cap 4.1.3). The collector defines
// eight cdc_ properties on the page's window, to see whether chromedriver reads
// them. In an isolated frame (CAP_ISOLATE) it has no page window and is handed
// the frame's own instead. Cap's older scan looks for cdc_ names in that same
// window, finds the bait and takes every visitor for an automated browser: the
// flag automation_globals, and a refused solve when the key blocks automated
// browsers. So the bait is planted only when the page's window ($W) is not the
// frame's ($F). A real chromedriver's cdc_ names in the frame are still found.
const instrumentationPath = `${core}/instrumentation.js`;
const instrumentation = readFileSync(instrumentationPath, 'utf8');
const BAIT = /^try\{(?=\[(?:"\w+",?)+\]\.forEach\(function\(\$n\)\{var \$k="cdc_)/gm;
if ([...instrumentation.matchAll(BAIT)].length !== 1) {
  fail(`${instrumentationPath} no longer plants its cdc_ properties in one place`);
}
if (instrumentation.split('defineProperty($W,').length !== 2) {
  fail(`${instrumentationPath} defines other properties on the window it watches`);
}
if (
  !instrumentation.includes('const COLLECTOR_HEAD = `function($W,$F,') ||
  !instrumentation.includes('(${iso}?window:parent,window,')
) {
  fail(`${instrumentationPath} no longer hands an isolated frame its own window`);
}
const unbaited = instrumentation.replace(BAIT, () => 'if($W!==$F)try{');

// 12. Text widths (capjs-core, every 4.x). Cap measures the width of some text
// once, as the frame loads, and takes a client whose widths are all zero for
// one that draws nothing: the flag geometry_unmeasured, and a refused solve
// when the key blocks automated browsers. An isolated frame (CAP_ISOLATE) runs
// in a process of its own in Chromium and lays nothing out until the browser
// has told it its size, some milliseconds after it loads, so ordinary Chrome
// and Brave visitors were refused at random. The isolated frame now waits for
// text to have a width before it measures: the frame's resize event, or a
// timer, says when. A client that never lays out text is still measured, and
// caught, after LAYOUT_WAIT_MS (the widget gives a solve 20 seconds).
const LAYOUT_WAIT_MS = 5000;
const PROBE = 'throw 0;${buildProbe(pKey, sg, PA)}';
const probeAt = unbaited.indexOf(PROBE);
const frameLoad = unbaited.lastIndexOf('window.onload=async function(){', probeAt);
if (probeAt < 0 || unbaited.indexOf(PROBE, probeAt + 1) >= 0 || frameLoad < 0) {
  fail(`${instrumentationPath} no longer takes its measurements in one place, as the frame loads`);
}
if (!unbaited.includes('var ${iso}=0;try{${N("$P")}.document.nodeType}catch(e){${iso}=1}')) {
  fail(`${instrumentationPath} no longer tells an isolated frame by its parent`);
}
const LAYOUT_WAIT =
  'if(${iso})await new Promise(function(done){' +
  'var laid=function(){var s=document.createElement("span");' +
  's.style.cssText="position:absolute;white-space:nowrap";s.textContent="m";' +
  'document.body.appendChild(s);var w=s.getBoundingClientRect().width;s.remove();return w>0};' +
  'if(laid())return done();' +
  'var end=function(){clearInterval(poll);clearTimeout(limit);' +
  'window.removeEventListener("resize",look);done()};' +
  'var look=function(){if(laid())end()};' +
  `var poll=setInterval(look,50),limit=setTimeout(end,${LAYOUT_WAIT_MS});` +
  'window.addEventListener("resize",look)});';
const instrumentationPatched = unbaited.replace(PROBE, () =>
  PROBE.replace('throw 0;', () => `throw 0;${LAYOUT_WAIT}`),
);

writeFileSync(path, patched);
writeFileSync('src/events/context.js', context);
writeFileSync(policyPath, policyPatched);
writeFileSync(signalsPath, `export const SIGNALS = ${JSON.stringify(trimmed)};\n`);
writeFileSync(detectPath, detectPatched);
writeFileSync(feedbackPath, feedbackPatched);
writeFileSync(capPath, capPatched);
writeFileSync(instrumentationPath, instrumentationPatched);
