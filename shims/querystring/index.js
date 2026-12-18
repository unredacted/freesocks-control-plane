'use strict';
/**
 * FCP's stand-in for Node's `querystring`, for the Convex V8 isolate only.
 *
 * The Fastly SDK requires `querystring` when it loads. The V8 bundle has no
 * Node built-ins, so this package answers that bare name there. Nothing calls
 * it in practice: convex/lib/edges/providers/fastly/fetchTransport.ts replaces
 * the one SDK method that used it. In Node (and in the test suite) the
 * built-in always wins over a package of the same name.
 *
 * Local on purpose: no third-party code for a module that never runs.
 */
function stringify(obj, sep, eq) {
  sep = sep || '&';
  eq = eq || '=';
  if (!obj || typeof obj !== 'object') return '';
  const out = [];
  for (const key of Object.keys(obj)) {
    const values = Array.isArray(obj[key]) ? obj[key] : [obj[key]];
    for (const v of values) {
      const s = v === undefined || v === null || typeof v === 'object' ? '' : String(v);
      out.push(encodeURIComponent(key) + eq + encodeURIComponent(s));
    }
  }
  return out.join(sep);
}

function parse(str, sep, eq) {
  sep = sep || '&';
  eq = eq || '=';
  const out = {};
  if (typeof str !== 'string' || str.length === 0) return out;
  for (const part of str.split(sep)) {
    if (!part) continue;
    const i = part.indexOf(eq);
    const k = decodeURIComponent((i < 0 ? part : part.slice(0, i)).replace(/\+/g, ' '));
    const v = i < 0 ? '' : decodeURIComponent(part.slice(i + 1).replace(/\+/g, ' '));
    if (Object.prototype.hasOwnProperty.call(out, k)) {
      out[k] = Array.isArray(out[k]) ? out[k].concat(v) : [out[k], v];
    } else out[k] = v;
  }
  return out;
}

module.exports = {
  stringify,
  parse,
  encode: stringify,
  decode: parse,
  escape: encodeURIComponent,
  unescape: decodeURIComponent,
};
