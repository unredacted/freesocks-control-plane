/**
 * Changing a backend's setup (docs/servers.md "Changing a backend's setup"),
 * pure and unit-tested: the sheet's input filled in from the current setup,
 * and what a change does, in words, before it runs. On a backend FCP writes,
 * the profile and every mode already set up stay exactly as they are (the
 * server refuses anything else): the zone for origin names changes in place,
 * and an added mode runs the setup again. A zone is known by its id: another
 * account holding the same zone id is the same zone. No em-dashes.
 */
import { EDGE_PROVIDER_META } from '../../../../lib/edgeProviderMeta';
import type { EdgeLocationAdmin, EdgeProviderId } from '../../../../../shared/contracts/edges';
import type {
  BackendSetupInput,
  BackendSetupView,
  ModeSetupInput,
} from '../../../../../shared/contracts/servers';
import { shapeWords } from './words';

/**
 * A DNS account whose zones can hold origin names: the sheet lists its zones
 * from its catalog and its own locations (../../edges/forms/zones.ts).
 */
export interface OriginAccount {
  id: string;
  name: string;
  enabled: boolean;
  locations: readonly Pick<EdgeLocationAdmin, 'placement'>[];
}

/** The provider accounts that hold DNS zones, switched-on first: the ones origin names can go in. */
export function originAccountsOf(
  accounts: ReadonlyArray<OriginAccount & { provider: EdgeProviderId }>,
): OriginAccount[] {
  return accounts
    .filter((a) => EDGE_PROVIDER_META[a.provider].providesDns)
    .sort((a, b) => Number(b.enabled) - Number(a.enabled))
    .map((a) => ({ id: a.id, name: a.name, enabled: a.enabled, locations: a.locations }));
}

/** The account and zone the sheet asks for; an empty `zoneId` is a zone not picked yet. */
export interface OriginPick {
  accountId: string;
  zoneId: string;
}

/** A zone the sheet knows by id and name. */
export interface OriginZone {
  id: string;
  name: string;
}

/** One mode as the sheet sends it, exactly as it was asked for. */
export function modeInputOf(m: BackendSetupView['modes'][number]): ModeSetupInput {
  return {
    slug: m.slug,
    name: m.name,
    shape: { ...m.shape },
    ...(m.familySlug ? { familySlug: m.familySlug } : {}),
    acceptProxyProtocol: m.acceptProxyProtocol,
    ...(m.ws ? { ws: { ...m.ws } } : {}),
    ...(m.hysteria ? { hysteria: { ...m.hysteria } } : {}),
  };
}

/** The sheet's starting point: the current setup, or null when there is none to start from. */
export function setupInputOf(
  view: BackendSetupView | null,
): Pick<BackendSetupInput, 'profileName' | 'modes' | 'originDns'> | null {
  if (!view?.exists || !view.profile || view.modes.length === 0) return null;
  return {
    profileName: view.profile.name,
    modes: view.modes.map(modeInputOf),
    originDns: view.originDns
      ? { accountId: view.originDns.accountId, zoneId: view.originDns.zoneId }
      : null,
  };
}

/**
 * The modes that are set up (their transport and group found): these stay as
 * they are. A mode a stopped run never got that far with may be changed or
 * taken out again.
 */
export function setUpSlugs(view: BackendSetupView | null): Set<string> {
  return new Set((view?.modes ?? []).filter((m) => m.transport && m.group.uuid).map((m) => m.slug));
}

/** The name of a zone, as far as the sheet knows it. */
function zoneOf(view: BackendSetupView, zoneId: string, zones: readonly OriginZone[]): string {
  const known = zones.find((z) => z.id === zoneId)?.name;
  if (known) return known;
  return view.originDns?.zoneId === zoneId ? view.originDns.zoneName : 'another zone';
}

export interface ChangeWords {
  /** Whether the change changes anything at all. */
  changed: boolean;
  /** What changes, one sentence each. */
  lines: string[];
  /** What sending it does, and what it leaves alone. */
  effect: string;
  /** The toast once it is sent. */
  done: string;
}

/**
 * What changing a set-up backend's setup to `next` does: the origin names
 * (recorded at once, nothing on the backend or a node moves) and the modes
 * added (the setup runs again; what is set up is found as it is). `zones` are
 * the zones the sheet lists, for their names. An account whose zone is not
 * picked yet changes nothing: the sheet asks for the zone before sending.
 */
export function setupChangeWords(
  view: BackendSetupView,
  next: { modes: readonly ModeSetupInput[]; origin: OriginPick | null },
  zones: readonly OriginZone[],
): ChangeWords {
  const generation = view.generation + 1;
  const setUp = setUpSlugs(view);
  const added = next.modes.filter((m) => !setUp.has(m.slug));
  const dropped = view.modes.filter(
    (v) => !setUp.has(v.slug) && !next.modes.some((m) => m.slug === v.slug),
  );
  const from = view.originDns ?? null;
  const pending = next.origin !== null && !next.origin.zoneId;
  const to = pending ? null : next.origin;
  const key = (o: OriginPick | null) => (o ? `${o.accountId}|${o.zoneId}` : '');
  const originMoved = !pending && key(from) !== key(to);
  const toName = to ? zoneOf(view, to.zoneId, zones) : null;
  const lines: string[] = [];
  if (originMoved) {
    if (!from) lines.push(`WebSocket nodes get their origin hostnames under ${toName}.`);
    else if (!to)
      lines.push(
        `No zone for origin hostnames any more. Each WebSocket node enrolled from now on needs a hostname set by hand.`,
      );
    else if (from.zoneId === to.zoneId)
      lines.push(`Origin hostnames stay under ${from.zoneName}, through another account.`);
    else lines.push(`Origin hostnames move from ${from.zoneName} to ${toName}.`);
  }
  for (const m of added)
    lines.push(`Adds the mode ${m.name || m.slug || 'without a name'} (${shapeWords(m.shape)}).`);
  for (const m of dropped) lines.push(`Takes out the mode ${m.name}, which was never set up.`);
  if (added.length > 0 || dropped.length > 0)
    return {
      changed: true,
      lines,
      effect:
        `The setup runs again as generation ${generation}. Modes already set up keep their ` +
        `transports, groups and placements, and the run stops if one changed on the backend. ` +
        (added.length === 0
          ? ''
          : `${
              added.length === 1 ? 'The new mode gets its' : 'The new modes get their'
            } group and placement. Its transport must already be in the profile, from Add a transport on a node's page. `) +
        `No node can enroll or be approved until the run is done. Members are not affected.`,
      done: 'The setup runs again.',
    };
  if (originMoved) {
    // Another zone, or none: the names of nodes that served nobody follow it.
    const zoneMoves = !!from && from.zoneId !== to?.zoneId;
    let nodes = '';
    if (zoneMoves && toName)
      nodes =
        ` A WebSocket node that has served nobody, or is still waiting for a hostname, gets ` +
        `one under ${toName} in a new machine revision, applied on the role's next run. FCP ` +
        `removes its record under ${from.zoneName}.`;
    else if (zoneMoves)
      nodes =
        ` A WebSocket node that has served nobody loses its hostname under ${from.zoneName} ` +
        `and waits for one again.`;
    else if (toName)
      nodes =
        ` A WebSocket node still waiting for a hostname gets one under ${toName} in a new ` +
        `machine revision, applied on the role's next run.`;
    return {
      changed: true,
      lines,
      effect:
        `Recorded at once as generation ${generation}. Nothing changes on the backend, or on ` +
        (zoneMoves
          ? `nodes that serve members or are fronted.`
          : `nodes that already have a hostname or serve members.`) +
        nodes,
      done: 'Origin hostnames changed. Nothing on the backend moved.',
    };
  }
  return { changed: false, lines, effect: 'Nothing is changed yet.', done: '' };
}

/** One line on the Servers home about how the backend is set up. */
export function setupSummary(view: BackendSetupView): string {
  const n = view.modes.length;
  const head = `${view.adopted ? 'Adopted and set up' : 'Set up'} for ${n} mode${
    n === 1 ? '' : 's'
  } (generation ${view.generation}).`;
  if (view.originDns) return `${head} Origin hostnames under ${view.originDns.zoneName}.`;
  return view.modes.some((m) => m.shape.transport === 'ws')
    ? `${head} No zone for origin hostnames, so each WebSocket node needs one set by hand.`
    : `${head} No zone for origin hostnames.`;
}
