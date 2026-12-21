/**
 * sing-box JSON renderer. The backend emits one outbound per Host tagged with the
 * Host remark, plus selector/urltest groups listing those tags. Each listener's
 * template outbound is found by its matcher (tag, or server:server_port, or the
 * whole single-outbound body) and verified against what the listener speaks;
 * we clone it per assigned endpoint (server, server_port, tls.server_name, tag
 * = label), drop the template outbounds, replace their membership in every
 * group with the emitted tags, and (per rule) ensure a `urltest` group named
 * after the auto group that contains exactly the emitted tags and is the
 * selector's default. Fail-open on any unknown shape.
 *
 * Removing a template never leaves a dangling reference: every other mention
 * of its tag (route rules, `route.final`, DNS/outbound `detour`s, group
 * `default`s) is rewritten to the rendered fallback or pruned structurally
 * (`refs.ts`), so the config stays valid instead of falling back to the
 * original body, which would hand the template's address back out. An
 * outbound the caller withholds (`RenderInput.withholds`) goes the same way,
 * and so (under `withholdUnaddressed`) does every outbound or endpoint whose
 * address cannot be read (render/addresses.ts).
 */
import { AUTO_GROUP_NAME } from '../../../../src/shared/entryNames';
import { sameAddress } from '../hosts';
import { codecFor, type ListenerProto } from '../protocols';
import { singboxEntryAddresses, singboxIsEntry, type OutgoingEntries } from './addresses';
import { cloneJson, pruneRefs, uniqueName } from './refs';
import {
  retainedTemplates,
  templateEntries,
  AUTO_GROUP_TEST_URL,
  orderEndpoints,
  resolveMatchers,
  templateIdentities,
  withheldEntries,
  type MatchableEntry,
  type RenderInput,
  type RenderMatcher,
  type RenderOutput,
} from './types';

type Obj = Record<string, unknown>;

function isObj(v: unknown): v is Obj {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

const NON_PROXY_TYPES = new Set(['direct', 'block', 'dns', 'selector', 'urltest']);

/** The outbound a dangling reference falls back to: a proxy or group first, any tag otherwise. */
function fallbackTag(list: unknown[]): string | null {
  let any: string | null = null;
  for (const ob of list) {
    if (!isObj(ob) || typeof ob.tag !== 'string') continue;
    any ??= ob.tag;
    if (!NON_PROXY_TYPES.has(String(ob.type))) return ob.tag;
  }
  return any;
}

/** Whether an outbound's tls / transport blocks agree with the listener. */
function outboundAgrees(ob: Obj, proto: ListenerProto): boolean {
  const tls = isObj(ob.tls) ? ob.tls : null;
  const tlsOn = !!tls && tls.enabled !== false;
  const reality = tlsOn && isObj(tls!.reality) && (tls!.reality as Obj).enabled !== false;
  const transport = isObj(ob.transport) ? String(ob.transport.type ?? '') : '';
  const streamAgrees =
    proto.streamTransport === 'raw'
      ? transport === '' || transport === 'tcp'
      : proto.streamTransport === 'udp'
        ? true
        : transport === proto.streamTransport;
  switch (proto.security) {
    case 'reality':
      return streamAgrees && reality;
    case 'tls':
      return streamAgrees && tlsOn && !reality;
    case 'none':
      return streamAgrees && !tlsOn;
  }
}

function entriesOf(outbounds: readonly unknown[]): MatchableEntry<Obj>[] {
  const out: MatchableEntry<Obj>[] = [];
  for (const ob of outbounds) {
    if (!isObj(ob) || typeof ob.type !== 'string') continue;
    if (NON_PROXY_TYPES.has(ob.type) || Array.isArray(ob.outbounds)) continue;
    const address = typeof ob.server === 'string' ? ob.server : null;
    const port = typeof ob.server_port === 'number' ? ob.server_port : null;
    out.push({
      entry: ob,
      identity: typeof ob.tag === 'string' ? ob.tag : null,
      address,
      port,
      supported: (proto) => codecFor(proto, 'singbox').includes(String(ob.type)),
      agrees: (proto) => outboundAgrees(ob, proto),
    });
  }
  return out;
}

/** Which listeners resolve in this body (the pipeline's eligibility pass). */
export function matchSingbox(body: string, matchers: readonly RenderMatcher[]) {
  let cfg: unknown;
  try {
    cfg = JSON.parse(body);
  } catch {
    return null;
  }
  if (!isObj(cfg) || !Array.isArray(cfg.outbounds)) return null;
  return resolveMatchers(entriesOf(cfg.outbounds as unknown[]), matchers, sameAddress);
}

export function renderSingbox(input: RenderInput): RenderOutput {
  let cfg: unknown;
  try {
    cfg = JSON.parse(input.body);
  } catch {
    return { body: input.body, applied: false, reason: 'not_json', emitted: 0 };
  }
  if (!isObj(cfg) || !Array.isArray(cfg.outbounds)) {
    return { body: input.body, applied: false, reason: 'no_outbounds', emitted: 0 };
  }
  const outbounds = cfg.outbounds as unknown[];
  const entries = entriesOf(outbounds);
  const resolved = resolveMatchers(entries, input.matchers, sameAddress);
  const { templates, matches } = resolved;
  // sing-box has no VLESS Encryption: the backend leaves an encrypted twin out
  // of this format, and an outbound that still carries a twin's tag would be
  // the encrypted transport spoken plainly. It is a template to drop, never one
  // to copy.
  const templateObjs = templateEntries(resolved);
  if (templates.size === 0)
    return {
      body: input.body,
      applied: false,
      reason: 'no_template_outbounds',
      emitted: 0,
      listeners: matches,
    };
  const templateSet = templateIdentities(entries, templateObjs);
  const isTemplate = (ob: Obj) =>
    templateObjs.has(ob) || (typeof ob.tag === 'string' && templateSet.has(ob.tag));
  // Outbounds edge-required delivery leaves out; their tags go from every group
  // and reference with them (unless an outbound that stays holds the same tag).
  const withheld = withheldEntries(entries, input.matchers, isTemplate, input.withholds);
  const withheldObjs = new Set<unknown>(withheld.map((w) => w.entry));
  const withheldIds: Array<string | null> = withheld.map((w) => w.identity);
  // Entries that say nowhere (no server, no peer address): nothing shows they
  // are not the node. An endpoint (WireGuard, Tailscale) is an entry too.
  const endpoints = Array.isArray(cfg.endpoints) ? (cfg.endpoints as unknown[]) : null;
  if (input.withholdUnaddressed) {
    const unaddressed = [
      ...outbounds.filter((ob) => isObj(ob) && singboxIsEntry(ob) && !isTemplate(ob)),
      ...(endpoints ?? []).filter(isObj),
    ].filter((ob): ob is Obj => isObj(ob) && singboxEntryAddresses(ob).length === 0);
    for (const ob of unaddressed) {
      withheldObjs.add(ob);
      withheldIds.push(typeof ob.tag === 'string' ? ob.tag : null);
    }
  }
  const withheldTags = new Set(withheldIds.filter((t): t is string => t !== null));
  for (const ob of [...outbounds, ...(endpoints ?? [])])
    if (isObj(ob) && !withheldObjs.has(ob) && typeof ob.tag === 'string')
      withheldTags.delete(ob.tag);
  const base: Obj =
    endpoints && endpoints.some((e) => withheldObjs.has(e))
      ? { ...cfg, endpoints: endpoints.filter((e) => !withheldObjs.has(e)) }
      : cfg;

  const taken = new Set<string>();
  let autoGroupIsGroup = false;
  for (const ob of outbounds) {
    if (!isObj(ob) || typeof ob.tag !== 'string') continue;
    if (isTemplate(ob)) continue;
    taken.add(ob.tag);
    if (ob.tag === AUTO_GROUP_NAME && Array.isArray(ob.outbounds)) autoGroupIsGroup = true;
  }

  // The auto group reuses an existing GROUP of that name; a non-group outbound
  // already holding the name forces a suffixed one so tags stay unique.
  const autoName = autoGroupIsGroup ? AUTO_GROUP_NAME : uniqueName(AUTO_GROUP_NAME, taken);
  if (input.rule.autoGroup) taken.add(autoName);

  const emitted: Obj[] = [];
  for (const ep of orderEndpoints(input.endpoints, input.rule)) {
    const tpl = templates.get(ep.listenerKey);
    if (!tpl) continue;
    const clone = cloneJson(tpl);
    const tag = uniqueName(ep.label, taken);
    taken.add(tag);
    clone.tag = tag;
    clone.server = ep.address;
    clone.server_port = ep.port;
    if (ep.sni !== null && isObj(clone.tls)) clone.tls = { ...clone.tls, server_name: ep.sni };
    // The HTTP transports carry their own Host, which an L7 front must see as
    // its own hostname (and an L4 edge as the name it presents). `path` /
    // `service_name` stay exactly as the backend wrote them: they are the node's
    // routing, not the front's.
    if (ep.hostHeader !== null && isObj(clone.transport)) {
      const transport = clone.transport;
      if (transport.type === 'ws') {
        const headers = isObj(transport.headers) ? { ...transport.headers } : {};
        headers.Host = ep.hostHeader;
        clone.transport = { ...transport, headers };
      } else if (transport.type === 'httpupgrade') {
        clone.transport = { ...transport, host: ep.hostHeader };
      }
      // gRPC takes the authority from the server name; nothing to write.
    }
    emitted.push(clone);
  }
  // Drop-only: no endpoint to emit (empty pool): remove the templates, prune
  // their group memberships, and drop the groups that end up empty (the auto
  // group included: an empty urltest is not a valid outbound).
  const dropOnly = emitted.length === 0;
  if (dropOnly && !input.rule.dropTemplateEntries)
    return {
      body: input.body,
      applied: false,
      reason: 'no_endpoints_rendered',
      emitted: 0,
      listeners: matches,
    };
  const emittedTags = emitted.map((e) => e.tag as string);
  const useAuto = input.rule.autoGroup && !dropOnly;
  // A template found by address may carry a tag no group names; groups are
  // swapped by tag, so every template's tag (when it has one) is in the set.
  for (const t of templateObjs) if (typeof t.tag === 'string') templateSet.add(t.tag);
  // The templates that stay beside the rendered outbounds (drop off): the
  // plain ones only. A twin is never kept in this format.
  const retained = retainedTemplates(resolved, input.rule, { twins: false });
  const retainedTags = templateIdentities(entries, retained);
  for (const t of retained) if (typeof t.tag === 'string') retainedTags.add(t.tag);
  const isRetained = (ob: Obj) =>
    retained.has(ob) || (typeof ob.tag === 'string' && retainedTags.has(ob.tag));
  const removedTemplates = [...templateSet].filter((t) => !retainedTags.has(t));

  const next: unknown[] = [];
  let inserted = false;
  let sawAutoGroup = false;
  for (const ob of outbounds) {
    if (!isObj(ob)) {
      next.push(ob);
      continue;
    }
    const tag = typeof ob.tag === 'string' ? ob.tag : null;
    if (withheldObjs.has(ob)) continue;
    if (isTemplate(ob)) {
      if (!inserted) {
        inserted = true;
        next.push(...emitted);
      }
      if (isRetained(ob)) next.push(ob);
      continue;
    }
    if (Array.isArray(ob.outbounds)) {
      // A group: swap template members for the emitted tags (once, in place).
      const members: unknown[] = [];
      let swapped = false;
      for (const m of ob.outbounds) {
        if (typeof m === 'string' && withheldTags.has(m)) continue;
        if (typeof m === 'string' && templateSet.has(m)) {
          if (!swapped) {
            swapped = true;
            if (useAuto && tag !== autoName) members.push(autoName);
            members.push(...emittedTags);
          }
          if (retainedTags.has(m)) members.push(m);
          continue;
        }
        members.push(m);
      }
      const group: Obj = { ...ob, outbounds: members };
      // Only ADOPT an operator group of that name when the auto group is on:
      // with `autoGroup` off the name is the operator's, not ours.
      if (useAuto && tag === autoName && autoGroupIsGroup) {
        sawAutoGroup = true;
        group.outbounds = emittedTags;
        group.type = 'urltest';
      }
      if (typeof ob.default === 'string' && templateSet.has(ob.default)) {
        if (dropOnly) delete group.default;
        else group.default = useAuto ? autoName : emittedTags[0];
      } else if (useAuto && ob.type === 'selector' && swapped && ob.default === undefined) {
        group.default = autoName;
      }
      next.push(group);
      continue;
    }
    next.push(ob);
  }
  if (!inserted)
    return {
      body: input.body,
      applied: false,
      reason: 'template_not_in_outbounds',
      emitted: 0,
      listeners: matches,
    };
  if (useAuto && !sawAutoGroup) {
    next.push({
      type: 'urltest',
      tag: autoName,
      outbounds: emittedTags,
      url: AUTO_GROUP_TEST_URL,
      interval: '3m',
      tolerance: 50,
      interrupt_exist_connections: false,
    });
  }
  const withheldOut = withheldIds.length > 0 ? { withheld: withheldIds } : {};
  if (removedTemplates.length === 0 && withheldTags.size === 0) {
    return {
      body: JSON.stringify({ ...base, outbounds: next }),
      applied: true,
      emitted: emitted.length,
      listeners: matches,
      ...withheldOut,
    };
  }

  // Templates (or withheld outbounds) were removed: nothing may still
  // reference them. Groups left without members go too, and so does anything
  // that pointed at them (iterate until stable; a selector of only dropped
  // tags cascades).
  const removed = new Set<string>([...removedTemplates, ...withheldTags]);
  let list = next;
  for (let changed = true; changed;) {
    changed = false;
    const keep: unknown[] = [];
    for (const ob of list) {
      if (!isObj(ob) || !Array.isArray(ob.outbounds)) {
        keep.push(ob);
        continue;
      }
      const members = ob.outbounds.filter((m) => !(typeof m === 'string' && removed.has(m)));
      if (members.length === 0) {
        if (typeof ob.tag === 'string') removed.add(ob.tag);
        changed = true;
        continue;
      }
      const g: Obj = { ...ob, outbounds: members };
      if (typeof g.default === 'string' && removed.has(g.default)) delete g.default;
      keep.push(g);
    }
    list = keep;
  }
  const fallback =
    useAuto && !removed.has(autoName) ? autoName : (emittedTags[0] ?? fallbackTag(list));
  const pruned = pruneRefs({ ...base, outbounds: list }, removed, fallback) as Obj;
  return {
    body: JSON.stringify(pruned),
    applied: true,
    ...(dropOnly ? { reason: 'templates_dropped' } : {}),
    emitted: emitted.length,
    listeners: matches,
    ...withheldOut,
  };
}

/**
 * Every address the outbounds and endpoints of a body connect to
 * (render/addresses.ts), and how many entries say nowhere: the leak check's
 * input. A body that does not parse holds nothing it can read.
 */
export function singboxEntries(body: string): OutgoingEntries {
  const out: OutgoingEntries = { addresses: [], unaddressed: 0 };
  let cfg: unknown;
  try {
    cfg = JSON.parse(body);
  } catch {
    return out;
  }
  if (!isObj(cfg)) return out;
  const read = (list: unknown, isEntry: (o: Obj) => boolean) => {
    if (!Array.isArray(list)) return;
    for (const ob of list) {
      if (!isObj(ob)) continue;
      const a = singboxEntryAddresses(ob);
      out.addresses.push(...a);
      if (a.length === 0 && isEntry(ob)) out.unaddressed++;
    }
  };
  read(cfg.outbounds, singboxIsEntry);
  read(cfg.endpoints, () => true);
  return out;
}
