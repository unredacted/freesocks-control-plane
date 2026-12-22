/**
 * One body out of a bundle key's slices ("Automatic", docs/auto-mode-design.md),
 * each slice already rendered at its own node (lib/subscriptionDelivery.ts).
 *
 *  - Link lists: every slice's links, in slice order (the member's country
 *    order of modes, main mode first): an app with no automatic group tries
 *    the first entry first. The slices come with the method in every name
 *    (`nameSlices`); a name an earlier slice still used gets the mode's name
 *    after it (`… · XHTTP`), so no two entries share a name.
 *    Base64-wrapped when the first slice was.
 *  - Mihomo / Clash YAML: every slice's proxies (a repeated name tagged as
 *    above); each slice's own auto group kept as `⚡ <mode>`; a new top group
 *    under the auto group's name, type `fallback` over those groups in slice
 *    order (the first mode while it answers, then the next), `lazy`. The first
 *    slice's document is the frame (rules, DNS, its selectors): where a
 *    selector listed the auto group it now lists the top group and then each
 *    mode's group, and the other slices' entries follow the first slice's.
 *  - sing-box JSON: the same frame, but the top group is a `urltest` over
 *    EVERY slice's entries, flat (sing-box has no ordered fallback; a group of
 *    groups is not relied on), with each mode's own `urltest` beside it.
 *  - Anything else (a slice in another format, or one that does not parse):
 *    the first slice alone (`merged: false`).
 */
import YAML from 'yaml';
import { AUTO_GROUP_NAME } from '../../src/shared/entryNames';
import { BUILT_IN_MODE_NAMES_EN } from './connectionModes';
import { decodeBase64Loose, encodeBase64 } from './edges/render/base64';
import { uniqueName } from './edges/render/refs';
import { nameEntryMethod, relabelMemberEntries, type EntryNaming } from './memberEntryNames';
import { AUTO_GROUP_TEST_URL } from './edges/render/types';
import { linkRemark } from './nodePinning';

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => typeof v === 'object' && v !== null && !Array.isArray(v);

const PROXY_LINE_RE = /^(vless|vmess|trojan|ss|ssr|hy2|hysteria2|tuic):\/\//i;

export interface MergeSlice {
  mode: string;
  content: string;
}

/** A body as its lines, and whether it came base64-wrapped; null when it is not a link list. */
function linkLines(content: string): { lines: string[]; encoded: boolean } | null {
  const trimmed = content.trim();
  if (!trimmed) return { lines: [], encoded: false };
  let body = trimmed;
  let encoded = false;
  if (!PROXY_LINE_RE.test(trimmed)) {
    const decoded = decodeBase64Loose(trimmed);
    if (decoded === null || !PROXY_LINE_RE.test(decoded.trim())) return null;
    body = decoded;
    encoded = true;
  }
  return {
    lines: body
      .split('\n')
      .map((l) => l.trim())
      .filter(Boolean),
    encoded,
  };
}

function renamed(line: string, name: string): string {
  const hash = line.indexOf('#');
  const head = hash < 0 ? line : line.slice(0, hash);
  return `${head}#${encodeURIComponent(name)}`;
}

/** The short name a merged entry is told apart by. */
export function modeTag(mode: string, label?: string | null): string {
  return label?.trim() || BUILT_IN_MODE_NAMES_EN[mode] || mode;
}

/** A name not yet taken: the name itself, else `<name> · <tag>`, else numbered. */
function freeName(name: string, tag: string, taken: Set<string>): string {
  let unique = name;
  if (taken.has(unique)) unique = `${name} · ${tag}`;
  for (let n = 2; taken.has(unique); n++) unique = `${name} · ${tag} ${n}`;
  taken.add(unique);
  return unique;
}

/** The group a mode's own auto group is renamed to. */
function modeGroupName(tag: string, taken: Set<string>): string {
  const name = uniqueName(`⚡ ${tag}`, taken);
  taken.add(name);
  return name;
}

/**
 * A frame's member list with the other slices folded in: the top group and
 * each mode's group where the auto group stood (or before the first slice's
 * first entry when it had none), the other slices' entries after the first
 * slice's last entry. No name twice.
 */
function foldMembers(
  members: readonly unknown[],
  a: { top: boolean; modeGroups: string[]; first: ReadonlySet<string>; others: string[] },
): unknown[] {
  const out: unknown[] = [];
  const seen = new Set<unknown>();
  const push = (m: unknown) => {
    if (typeof m === 'string' && seen.has(m)) return;
    seen.add(m);
    out.push(m);
  };
  const hasAuto = members.includes(AUTO_GROUP_NAME);
  const lastFirst = members.reduce<number>(
    (at, m, i) => (typeof m === 'string' && a.first.has(m) ? i : at),
    -1,
  );
  let groupsPlaced = !a.top;
  members.forEach((m, i) => {
    if (a.top && m === AUTO_GROUP_NAME) {
      push(AUTO_GROUP_NAME);
      a.modeGroups.forEach(push);
      groupsPlaced = true;
    } else {
      if (!groupsPlaced && !hasAuto && typeof m === 'string' && a.first.has(m)) {
        push(AUTO_GROUP_NAME);
        a.modeGroups.forEach(push);
        groupsPlaced = true;
      }
      push(m);
    }
    if (i === lastFirst) a.others.forEach(push);
  });
  return out;
}

function mergeClash(slices: readonly MergeSlice[], tags: string[]): string | null {
  const docs: Obj[] = [];
  for (const s of slices) {
    let doc: unknown;
    try {
      doc = YAML.parse(s.content);
    } catch {
      return null;
    }
    if (!isObj(doc) || !Array.isArray(doc.proxies)) return null;
    docs.push(doc);
  }
  const groupsOf = (d: Obj) =>
    Array.isArray(d['proxy-groups']) ? (d['proxy-groups'] as unknown[]) : [];
  const isAuto = (g: unknown): g is Obj =>
    isObj(g) && g.name === AUTO_GROUP_NAME && Array.isArray(g.proxies);
  const base = docs[0]!;
  const taken = new Set<string>([AUTO_GROUP_NAME]);
  for (const g of groupsOf(base)) if (isObj(g) && typeof g.name === 'string') taken.add(g.name);
  const proxies: unknown[] = [];
  const entries: string[][] = [];
  const modeGroups: Obj[] = [];
  const topMembers: string[] = [];
  docs.forEach((doc, i) => {
    const rename = new Map<string, string>();
    const names: string[] = [];
    for (const p of doc.proxies as unknown[]) {
      if (!isObj(p) || typeof p.name !== 'string') {
        if (i === 0) proxies.push(p);
        continue;
      }
      const n = i === 0 ? p.name : freeName(p.name, tags[i]!, taken);
      taken.add(n);
      rename.set(p.name, n);
      names.push(n);
      proxies.push(n === p.name ? p : { ...p, name: n });
    }
    entries.push(names);
    const auto = groupsOf(doc).find(isAuto);
    if (auto) {
      const name = modeGroupName(tags[i]!, taken);
      const members = (auto.proxies as unknown[])
        .map((m) => (typeof m === 'string' ? (rename.get(m) ?? m) : m))
        .filter((m): m is string => typeof m === 'string' && names.includes(m));
      if (members.length > 0) {
        modeGroups.push({ ...auto, name, proxies: members });
        topMembers.push(name);
        return;
      }
    }
    topMembers.push(...names);
  });
  const top = modeGroups.length > 0;
  const fold = {
    top,
    modeGroups: modeGroups.map((g) => g.name as string),
    first: new Set(entries[0]),
    others: entries.slice(1).flat(),
  };
  const frame: unknown[] = groupsOf(base)
    .filter((g) => !isAuto(g))
    .map((g) =>
      isObj(g) && Array.isArray(g.proxies) ? { ...g, proxies: foldMembers(g.proxies, fold) } : g,
    );
  const groups = top
    ? [
        {
          name: AUTO_GROUP_NAME,
          type: 'fallback',
          proxies: topMembers,
          // Checked like the modes' own groups (the renderer's URL and interval).
          url: typeof modeGroups[0]!.url === 'string' ? modeGroups[0]!.url : AUTO_GROUP_TEST_URL,
          interval: typeof modeGroups[0]!.interval === 'number' ? modeGroups[0]!.interval : 300,
          lazy: true,
        },
        ...modeGroups,
        ...frame,
      ]
    : frame;
  const out: Obj = { ...base, proxies };
  if (groups.length > 0 || Array.isArray(base['proxy-groups'])) out['proxy-groups'] = groups;
  return YAML.stringify(out, { lineWidth: 0 });
}

const NON_PROXY_TYPES = new Set(['direct', 'block', 'dns', 'selector', 'urltest']);

function mergeSingbox(slices: readonly MergeSlice[], tags: string[]): string | null {
  const cfgs: Obj[] = [];
  for (const s of slices) {
    let cfg: unknown;
    try {
      cfg = JSON.parse(s.content);
    } catch {
      return null;
    }
    if (!isObj(cfg) || !Array.isArray(cfg.outbounds)) return null;
    cfgs.push(cfg);
  }
  const isEntry = (ob: unknown): ob is Obj =>
    isObj(ob) &&
    typeof ob.tag === 'string' &&
    typeof ob.type === 'string' &&
    !NON_PROXY_TYPES.has(ob.type) &&
    !Array.isArray(ob.outbounds);
  const isAuto = (ob: unknown): ob is Obj =>
    isObj(ob) && ob.tag === AUTO_GROUP_NAME && Array.isArray(ob.outbounds);
  const base = cfgs[0]!;
  const taken = new Set<string>([AUTO_GROUP_NAME]);
  for (const ob of base.outbounds as unknown[])
    if (isObj(ob) && typeof ob.tag === 'string') taken.add(ob.tag);
  for (const ep of Array.isArray(base.endpoints) ? (base.endpoints as unknown[]) : [])
    if (isObj(ep) && typeof ep.tag === 'string') taken.add(ep.tag);
  const entries: string[][] = [];
  const added: Obj[][] = [];
  const modeGroups: Obj[] = [];
  const flat: string[] = [];
  let autoShape: Obj | null = null;
  cfgs.forEach((cfg, i) => {
    const rename = new Map<string, string>();
    const names: string[] = [];
    const mine: Obj[] = [];
    for (const ob of cfg.outbounds as unknown[]) {
      if (!isEntry(ob)) continue;
      const tag = ob.tag as string;
      const n = i === 0 ? tag : freeName(tag, tags[i]!, taken);
      rename.set(tag, n);
      names.push(n);
      if (i > 0) mine.push(n === tag ? ob : { ...ob, tag: n });
    }
    entries.push(names);
    added.push(mine);
    const auto = (cfg.outbounds as unknown[]).find(isAuto);
    if (auto) {
      autoShape ??= auto;
      const members = (auto.outbounds as unknown[])
        .map((m) => (typeof m === 'string' ? (rename.get(m) ?? m) : m))
        .filter((m): m is string => typeof m === 'string' && names.includes(m));
      if (members.length > 0) {
        modeGroups.push({ ...auto, tag: modeGroupName(tags[i]!, taken), outbounds: members });
        flat.push(...members);
        return;
      }
    }
    flat.push(...names);
  });
  const top = modeGroups.length > 0;
  const fold = {
    top,
    modeGroups: modeGroups.map((g) => g.tag as string),
    first: new Set(entries[0]),
    others: entries.slice(1).flat(),
  };
  const topGroup: Obj = {
    ...(autoShape ?? {
      url: AUTO_GROUP_TEST_URL,
      interval: '3m',
      tolerance: 50,
      interrupt_exist_connections: false,
    }),
    type: 'urltest',
    tag: AUTO_GROUP_NAME,
    outbounds: [...new Set(flat)],
  };
  const lastFirst = (base.outbounds as unknown[]).reduce<number>(
    (at, ob, i) => (isEntry(ob) && fold.first.has(ob.tag as string) ? i : at),
    -1,
  );
  const outbounds: unknown[] = [];
  let groupsPlaced = !top;
  (base.outbounds as unknown[]).forEach((ob, i) => {
    if (isAuto(ob)) {
      if (top) {
        outbounds.push(topGroup, ...modeGroups);
        groupsPlaced = true;
      }
    } else if (isObj(ob) && Array.isArray(ob.outbounds)) {
      outbounds.push({ ...ob, outbounds: foldMembers(ob.outbounds, fold) });
    } else {
      outbounds.push(ob);
    }
    if (i === lastFirst) outbounds.push(...added.slice(1).flat());
  });
  if (lastFirst < 0) outbounds.push(...added.slice(1).flat());
  if (!groupsPlaced) outbounds.push(topGroup, ...modeGroups);
  return JSON.stringify({ ...base, outbounds });
}

/**
 * A bundle key's slices with their member-facing names and, in each, the
 * method (`… · Direct · XHTTP`): the app lists several methods side by side, so
 * its names say which one an entry is. The member names come FIRST: an entry
 * named after its node is only recognised under the backend's own name
 * (lib/memberEntryNames.ts). With names off (`naming` null) the backend's own
 * names are left alone and the merge tells repeats apart as before. `method` =
 * the first slice's, when its entries carry it (`lastRender.method`).
 */
export function nameSlices(
  slices: readonly MergeSlice[],
  naming: EntryNaming | null,
): { slices: MergeSlice[]; method: string | null } {
  if (!naming) return { slices: [...slices], method: null };
  let method: string | null = null;
  const out = slices.map((s, i) => {
    const tag = modeTag(s.mode);
    const done = nameEntryMethod(relabelMemberEntries(s.content, naming).content, tag);
    if (i === 0 && done.named) method = tag;
    return { mode: s.mode, content: done.content };
  });
  return { slices: out, method };
}

export function mergeBundleBodies(
  slices: readonly MergeSlice[],
  labels: Readonly<Record<string, string | null>> = {},
): { content: string; merged: boolean } {
  if (slices.length === 0) return { content: '', merged: true };
  if (slices.length === 1) return { content: slices[0]!.content, merged: true };
  const tags = slices.map((s) => modeTag(s.mode, labels[s.mode]));
  const first = slices[0]!.content.trim();
  if (first.startsWith('{')) {
    const body = mergeSingbox(slices, tags);
    return body === null
      ? { content: slices[0]!.content, merged: false }
      : { content: body, merged: true };
  }
  if (!PROXY_LINE_RE.test(first) && decodeBase64Loose(first) === null) {
    const body = mergeClash(slices, tags);
    if (body !== null) return { content: body, merged: true };
  }
  const parsed = slices.map((s) => linkLines(s.content));
  if (parsed.some((p) => p === null)) return { content: slices[0]!.content, merged: false };
  const seen = new Set<string>();
  const out: string[] = [];
  parsed.forEach((p, i) => {
    const tag = tags[i]!;
    for (const line of p!.lines) {
      if (!PROXY_LINE_RE.test(line)) {
        // A comment or a line no codec reads: kept from the first slice only.
        if (i === 0) out.push(line);
        continue;
      }
      const name = linkRemark(line);
      if (name === null) {
        out.push(line);
        continue;
      }
      let unique = name;
      if (seen.has(unique)) unique = `${name} · ${tag}`;
      for (let n = 2; seen.has(unique); n++) unique = `${name} · ${tag} ${n}`;
      seen.add(unique);
      out.push(unique === name ? line : renamed(line, unique));
    }
  });
  const body = out.join('\n');
  return { content: parsed[0]!.encoded ? encodeBase64(body) : body, merged: true };
}
