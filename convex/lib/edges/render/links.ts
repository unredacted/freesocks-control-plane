/**
 * Link-list renderer (share-link lines, optionally base64-wrapped): the format
 * plain clients import. Each listener's template line is found by its matcher
 * (`#remark`, or the origin address:port, or the whole single-entry body) and
 * verified against what the listener speaks (render/uri.ts); each assigned
 * endpoint becomes a copy of that line with the edge address/port, the
 * selected SNI and a friendly label. Everything else in the list (other
 * transports, comments) passes through untouched, except an entry the caller
 * withholds (`RenderInput.withholds`), which is left out, and under
 * `withholdUnaddressed` every line whose address cannot be read (a comment, a
 * link no decoder in render/addresses.ts understands).
 */
import { sameAddress } from '../hosts';
import { linkLineAddress, type OutgoingEntries } from './addresses';
import { decodeBase64Loose, encodeBase64 } from './base64';
import { parseClientEncryption } from '../../backend/vlessEncryption';
import {
  orderEndpoints,
  planEntries,
  resolveMatchers,
  retainedTemplates,
  templateEntries,
  templateIdentities,
  withheldEntries,
  type MatchableEntry,
  type RenderInput,
  type RenderMatcher,
  type RenderOutput,
} from './types';
import {
  fragmentText,
  parseProxyUri,
  rewriteProxyUri,
  uriAgrees,
  uriSupported,
  type ParsedUri,
} from './uri';

const PROXY_LINE_RE = /^(vless|vmess|trojan|ss|ssr|hy2|hysteria2|tuic):\/\//i;
/** A share link of any scheme. */
const SHARE_LINK_RE = /^[a-z][a-z0-9+.-]*:\/\//i;

export function remarkOf(line: string): string | null {
  const u = parseProxyUri(line);
  if (u) return fragmentText(u);
  const i = line.indexOf('#');
  if (i < 0 || i === line.length - 1) return null;
  try {
    return decodeURIComponent(line.slice(i + 1));
  } catch {
    return null;
  }
}

/** Decode a possibly base64-wrapped link list into its lines. */
export function decodeLinkList(body: string): { lines: string[]; encoded: boolean } | null {
  const trimmed = body.trim();
  if (!trimmed) return null;
  let encoded = false;
  let text = trimmed;
  if (!PROXY_LINE_RE.test(trimmed)) {
    const decoded = decodeBase64Loose(trimmed);
    if (decoded !== null && PROXY_LINE_RE.test(decoded.trim())) {
      encoded = true;
      text = decoded;
    }
  }
  return { lines: text.split('\n').map((l) => l.trim()), encoded };
}

interface LineEntry {
  line: string;
  parsed: ParsedUri | null;
}

function entriesOf(lines: readonly string[]): MatchableEntry<LineEntry>[] {
  const out: MatchableEntry<LineEntry>[] = [];
  for (const line of lines) {
    if (!line || !PROXY_LINE_RE.test(line)) continue;
    const parsed = parseProxyUri(line);
    out.push({
      entry: { line, parsed },
      identity: parsed ? fragmentText(parsed) : remarkOf(line),
      address: parsed?.host ?? null,
      port: parsed?.port ?? null,
      supported: (proto) => !!parsed && uriSupported(parsed, proto),
      agrees: (proto) => !!parsed && uriAgrees(parsed, proto),
      encrypted:
        !!parsed &&
        parsed.scheme === 'vless' &&
        parseClientEncryption(parsed.params.get('encryption')) !== null,
    });
  }
  return out;
}

/** Which listeners resolve in this body (the pipeline's eligibility pass). */
export function matchLinks(body: string, matchers: readonly RenderMatcher[]) {
  const decoded = decodeLinkList(body);
  if (!decoded) return null;
  return resolveMatchers(entriesOf(decoded.lines), matchers, sameAddress);
}

export function renderLinks(input: RenderInput): RenderOutput {
  const decoded = decodeLinkList(input.body);
  if (!decoded) return { body: input.body, applied: false, reason: 'empty', emitted: 0 };
  const entries = entriesOf(decoded.lines);
  const resolved = resolveMatchers(entries, input.matchers, sameAddress);
  const { matches } = resolved;
  const chosen = templateEntries(resolved);
  if (chosen.size === 0) {
    return {
      body: input.body,
      applied: false,
      reason: 'no_template_lines',
      emitted: 0,
      listeners: matches,
    };
  }
  const templateLines = new Set([...chosen].map((t) => t.line));
  const templateIds = templateIdentities(entries, chosen);
  const isTemplateLine = (line: string): boolean =>
    templateLines.has(line) ||
    (PROXY_LINE_RE.test(line) &&
      (() => {
        const r = remarkOf(line);
        return r !== null && templateIds.has(r);
      })());
  const retained = retainedTemplates(resolved, input.rule);
  const retainedLines = new Set([...retained].map((t) => t.line));
  const retainedIds = templateIdentities(entries, retained);
  const isRetainedLine = (line: string): boolean => {
    if (retainedLines.has(line)) return true;
    const r = remarkOf(line);
    return r !== null && retainedIds.has(r);
  };
  const withheld = withheldEntries(
    entries,
    input.matchers,
    (e) => isTemplateLine(e.line),
    input.withholds,
  );
  const withheldLines = new Set(withheld.map((w) => w.entry.line));
  const withheldIds: Array<string | null> = withheld.map((w) => w.identity);
  const out: string[] = [];
  let replacedAny = false;
  for (const line of decoded.lines) {
    if (!line || withheldLines.has(line)) continue;
    if (input.withholdUnaddressed && !isTemplateLine(line) && linkLineAddress(line) === null) {
      // Nothing says where it connects, so nothing shows it is not the node.
      withheldLines.add(line);
      withheldIds.push(SHARE_LINK_RE.test(line) ? remarkOf(line) : null);
      continue;
    }
    if (isTemplateLine(line)) {
      if (!replacedAny) {
        replacedAny = true;
        out.push('__RELAY_ENDPOINTS__');
      }
      // With drop on, the template line goes: it carries the origin / former
      // index-0 address, and that is no reason to hand it out. With it off,
      // only the kind the encryption rule hands out stays.
      if (isRetainedLine(line)) out.push(line);
      continue;
    }
    out.push(line);
  }
  // Each endpoint's first choice, then the plain fallbacks: a link list has no
  // auto group, so the order is all that says which entry to use.
  const emitted: string[] = [];
  const plan = planEntries(orderEndpoints(input.endpoints, input.rule), resolved, input.rule);
  for (const { endpoint: ep, template: tpl, label } of plan.entries) {
    if (!tpl.parsed) continue;
    emitted.push(
      rewriteProxyUri(tpl.parsed, {
        address: ep.address,
        port: ep.port,
        sni: ep.sni,
        hostHeader: ep.hostHeader,
        label,
      }),
    );
  }
  if (emitted.length === 0 && !input.rule.dropTemplateEntries) {
    return {
      body: input.body,
      applied: false,
      reason: 'no_endpoints_rendered',
      emitted: 0,
      listeners: matches,
    };
  }
  const joined = out.flatMap((l) => (l === '__RELAY_ENDPOINTS__' ? emitted : [l])).join('\n');
  return {
    body: decoded.encoded ? encodeBase64(joined) : joined,
    applied: true,
    ...(emitted.length === 0 ? { reason: 'templates_dropped' } : {}),
    emitted: emitted.length,
    listeners: matches,
    ...(withheldIds.length > 0 ? { withheld: withheldIds } : {}),
  };
}

/**
 * Every share-link line's address in a (decoded) link list, decoded where the
 * scheme encodes it (render/addresses.ts), and how many non-empty lines say
 * nowhere: the leak check's input.
 */
export function linkEntries(body: string): OutgoingEntries {
  const decoded = decodeLinkList(body);
  if (!decoded) return { addresses: [], unaddressed: 0 };
  const out: OutgoingEntries = { addresses: [], unaddressed: 0 };
  for (const line of decoded.lines) {
    if (!line) continue;
    const a = linkLineAddress(line);
    if (a) out.addresses.push(a);
    else out.unaddressed++;
  }
  return out;
}

/** Every proxy line's address in a (decoded) link list. */
export function linkAddresses(body: string): Array<{ address: string; port: number }> {
  return linkEntries(body).addresses;
}
