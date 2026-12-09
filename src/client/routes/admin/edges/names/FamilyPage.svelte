<script lang="ts">
  /**
   * One SNI list (`/admin/servers/snis/lists/:slug`; docs/edges.md "The
   * page"). The header: back to SNI lists, the list's name with ONE pill (the
   * same as its card), its cover site, and "Add SNIs" (More: Find more SNIs,
   * Rename, Remove). Then:
   *
   *   Action needed   the list itself (off; SNIs found for it), then the
   *                   problems of its own SNIs (lib/snisModel.ts listProblems)
   *   Transports      each transport that uses it, with its status and ONE
   *                   next step (FamilyPort, the node page's TransportNames
   *                   for every node at once)
   *   SNIs            its SNIs as Preferred (in any country) / Usable /
   *                   Blocked / Not in use, one pill each and a cell per
   *                   censored country; chips filter by group; a click opens
   *                   the SNI on the SNIs view, where every action is
   *   What a member gets, Settings   folded
   *
   * "Rename" changes the list's name (components/NameDialog) and its slug with
   * it: the page moves to the new address (replacing this history entry). An
   * address the list had before still opens it and lands on the one it has now.
   *
   * Wording: ./lib/snisModel.ts, ./lib/listWords.ts, ./lib/transportWords.ts.
   */
  import { useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import Ellipsis from '@lucide/svelte/icons/ellipsis';
  import ListChecks from '@lucide/svelte/icons/list-checks';
  import Waypoints from '@lucide/svelte/icons/waypoints';
  import { Button } from '@client/components/ui/button';
  import { Checkbox } from '@client/components/ui/checkbox';
  import * as DropdownMenu from '@client/components/ui/dropdown-menu';
  import { Label } from '@client/components/ui/label';
  import { Skeleton } from '@client/components/ui/skeleton';
  import { Switch } from '@client/components/ui/switch';
  import { ApiCallError } from '@client/lib/api';
  import { edgeConfigQuery } from '@client/lib/edgesApi';
  import { fetchServerSummary, fetchServerTree } from '@client/lib/serversApi';
  import {
    actOnNames,
    applyVantage,
    bindFamily,
    familiesQuery,
    familyQuery,
    invalidateSni,
    networksQuery,
    removeFamily,
    updateFamily,
  } from '@client/lib/sniApi';
  import { putSniPreferences, sniPreferenceKeys } from '@client/lib/sniPreferencesApi';
  import { searchParam, setSearchParams } from '@client/lib/urlState.svelte';
  import { router } from '@client/stores/router.svelte';
  import ConfirmDialog from '../components/ConfirmDialog.svelte';
  import NameDialog from '../components/NameDialog.svelte';
  import { edgesPaths } from '../lib/routes';
  import { drainLength } from '../simple/drainWords';
  import AdvancedFold from '../../servers/ui/AdvancedFold.svelte';
  import Card from '../../servers/ui/Card.svelte';
  import Chip from '../../servers/ui/Chip.svelte';
  import PageHeader from '../../servers/ui/PageHeader.svelte';
  import AddSnisDialog from './AddSnisDialog.svelte';
  import AddSuggestionsDialog from './AddSuggestionsDialog.svelte';
  import FamilyPort from './FamilyPort.svelte';
  import FindMoreDialog from './FindMoreDialog.svelte';
  import MemberSample from './MemberSample.svelte';
  import MoveNameDialog from './MoveNameDialog.svelte';
  import SniProblems from './SniProblems.svelte';
  import SniTable from './SniTable.svelte';
  import {
    GROUP_LABEL,
    SNI_GROUPS,
    listPill,
    listProblems,
    listView,
    sniProblems,
    usedByWords,
    type SniFix,
    type SniGroup,
    type SniProblem,
    type SniRow,
  } from './lib/snisModel';
  import { snisReader } from './lib/snisReader.svelte';
  import { listSwitchLine } from './lib/listWords';
  import {
    pageNames,
    preferenceSavedWords,
    retireBody,
    withoutPreferred,
  } from './lib/sniPageWords';
  import { addedWords } from './lib/transportWords';
  import { sniErrorWords, vantageAppliedWords } from './lib/words';

  let { slug }: { slug: string } = $props();
  const qc = useQueryClient();
  const uid = $props.id();
  const family = familyQuery(() => slug);
  // The list answers to slugs it held before a rename: land on the one it has now.
  const here = (to: string) =>
    router.navigate(`${edgesPaths.family(to)}${router.search}`, { replace: true });
  $effect(() => {
    const current = family.data?.family.slug;
    if (current && current !== slug) here(current);
  });
  const read = snisReader();
  const families = familiesQuery();
  const codeOf = (e: unknown) => (e instanceof ApiCallError ? e.payload.error.code : null);
  const SELECT = 'border-border bg-background min-h-9 rounded-md border px-2 py-1.5 text-sm';

  let busy = $state(false);
  async function run<T>(work: () => Promise<T>): Promise<T | null> {
    busy = true;
    try {
      return await work();
    } catch (e) {
      toast.error(sniErrorWords(codeOf(e)));
      return null;
    } finally {
      busy = false;
      invalidateSni(qc);
    }
  }

  // --- its SNIs, in the SNIs view's groups --------------------------------------------------
  let view = $derived(family.data ? listView(family.data, read.curated, read.ranks) : null);
  // Its own SNIs' problems (the same rules as the SNIs view, which counts every list's).
  let problems = $derived(
    family.data
      ? listProblems(family.data, sniProblems(pageNames([family.data]), read.orders))
      : [],
  );
  let group = $state<SniGroup | null>(null);
  let rows = $derived(
    view ? (group ? view.rows[group] : SNI_GROUPS.flatMap((g) => view!.rows[g])) : [],
  );
  const openSni = (name: string) => router.navigate(edgesPaths.names({ sni: name }));

  // --- what opens over the page -------------------------------------------------------------
  const find = searchParam('find');
  let addOpen = $state(false);
  let suggestOpen = $state(false);
  let renameOpen = $state(false);
  let removeOpen = $state(false);
  let moveOpen = $state(false);
  let moving = $state<string[]>([]);
  let retireOpen = $state(false);
  let retiring = $state<string | null>(null);
  const edgeConfig = edgeConfigQuery();
  let drain = $derived(
    edgeConfig.data ? drainLength(edgeConfig.data.config.sniDrainMinutes) : 'the SNI drain time',
  );
  let lists = $derived(
    (families.data?.families ?? []).map((f) => ({
      slug: f.slug,
      label: f.label,
      cover: `${f.target.address}:${f.target.port}`,
    })),
  );

  function onFix(p: SniProblem, fix: SniFix) {
    const name = p.subject;
    switch (fix) {
      case 'turn_on':
        void run(() => updateFamily(slug, { enabled: true }));
        return;
      case 'add_suggestions':
        suggestOpen = true;
        return;
      case 'recheck':
        if (name) void run(() => actOnNames(slug, 'recheck', [name]));
        return;
      case 'retire':
        if (name) {
          retiring = name;
          retireOpen = true;
        }
        return;
      case 'move':
        if (name) {
          moving = [name];
          moveOpen = true;
        }
        return;
      case 'apply_checks':
        if (name && p.country) {
          const cc = p.country;
          void run(() => applyVantage(slug, [name], cc)).then(
            (r) => r && toast.success(vantageAppliedWords(r)),
          );
        }
        return;
      case 'unprefer':
        if (name && p.country) void unprefer(p.country, name);
        return;
      case 'details':
        if (name) openSni(name);
        return;
    }
  }

  /** Take a name out of one country's order (the server's order as read), as the SNIs view does. */
  async function unprefer(cc: string, name: string) {
    const was = (read.orders.find((o) => o.country === cc)?.names ?? [])
      .slice()
      .sort((a, b) => a.rank - b.rank)
      .map((n) => n.name);
    const next = withoutPreferred(was, name);
    const saved = await run(() => putSniPreferences(cc, next));
    if (!saved) return;
    qc.setQueryData(sniPreferenceKeys.country(cc), saved);
    toast.success(preferenceSavedWords(cc, was, next));
  }

  // --- the list itself -------------------------------------------------------------------------
  const setEnabled = (enabled: boolean) => run(() => updateFamily(slug, { enabled }));
  const setRequireH2 = (requireH2: boolean) => run(() => updateFamily(slug, { requireH2 }));
  const networks = networksQuery();
  const setNetwork = (network: string | null) => run(() => updateFamily(slug, { network }));
  async function remove() {
    removeOpen = false;
    if ((await run(() => removeFamily(slug))) !== null) router.navigate(edgesPaths.sniLists());
  }

  // --- using it on a transport by hand (a node's "Add an SNI list" is the usual way) ----------
  let bindOpen = $state(false);
  let backends = $state<{ slug: string; name: string }[]>([]);
  let backendSlug = $state('');
  let transports = $state<{ tag: string; uuid: string; target: string | null; names: string[] }[]>(
    [],
  );
  let transportUuid = $state('');
  let takeNames = $state(true);
  let chosen = $derived(transports.find((t) => t.uuid === transportUuid) ?? null);
  async function startBind() {
    bindOpen = true;
    const s = await run(fetchServerSummary);
    backends = (s?.instances ?? [])
      .filter((i) => i.observable)
      .map(({ slug, name }) => ({ slug, name }));
    backendSlug = backends[0]?.slug ?? '';
    await loadInbounds();
  }
  async function loadInbounds() {
    transports = [];
    transportUuid = '';
    if (!backendSlug) return;
    const tree = await run(() => fetchServerTree(backendSlug));
    transports = (tree?.profiles ?? [])
      .flatMap((p) => p.transports)
      .filter((i) => i.security === 'reality')
      .map((i) => ({
        tag: i.tag,
        uuid: i.transportUuid,
        target: i.realityTarget,
        names: i.serverNames ?? [],
      }));
    transportUuid = transports[0]?.uuid ?? '';
  }
  async function bind() {
    const t = chosen;
    if (!t) return;
    const done = await run(() =>
      bindFamily(slug, backendSlug, t.tag, { transportUuid: t.uuid, takeNames }),
    );
    if (done === null) return;
    bindOpen = false;
    if (done.imported) toast.message(addedWords(done.imported));
  }
  let changed = $derived(
    family.data
      ? [
          !family.data.family.enabled,
          !!family.data.family.network,
          family.data.family.requireH2,
        ].filter(Boolean).length
      : 0,
  );
</script>

{#snippet rowAction(r: SniRow)}
  <DropdownMenu.Root>
    <DropdownMenu.Trigger>
      {#snippet child({ props })}
        <Button {...props} variant="ghost" size="icon-sm" aria-label={`More for ${r.name}`}>
          <Ellipsis class="size-4" />
        </Button>
      {/snippet}
    </DropdownMenu.Trigger>
    <DropdownMenu.Content align="end">
      <DropdownMenu.Item onSelect={() => openSni(r.name)}>Open</DropdownMenu.Item>
      {#if r.page && r.page.row.status !== 'burned' && r.page.row.status !== 'retired'}
        <DropdownMenu.Item onSelect={() => void run(() => actOnNames(slug, 'recheck', [r.name]))}>
          Check it again
        </DropdownMenu.Item>
        <DropdownMenu.Item
          onSelect={() => {
            moving = [r.name];
            moveOpen = true;
          }}
        >
          Move to another list
        </DropdownMenu.Item>
      {:else if r.page?.row.status === 'retired'}
        <DropdownMenu.Item
          onSelect={() => void run(() => actOnNames(slug, 'reactivate', [r.name]))}
        >
          Bring it back
        </DropdownMenu.Item>
      {/if}
    </DropdownMenu.Content>
  </DropdownMenu.Root>
{/snippet}

{#if family.isPending}
  <div class="space-y-3"><Skeleton class="h-6 w-72" /><Skeleton class="h-32 w-full" /></div>
{:else if family.isError}
  <p class="text-destructive text-sm">{sniErrorWords(codeOf(family.error))}</p>
{:else if family.data && view}
  {@const f = family.data.family}
  {@const d = family.data}
  <PageHeader
    title={f.label}
    back={{ href: edgesPaths.sniLists(), label: 'SNI lists' }}
    status={listPill(f.enabled, d.bindings.length, view)}
    class="mb-6"
  >
    {#snippet meta()}
      <span class="font-mono">{f.target.address}:{f.target.port}</span>
      {#if f.requireH2}<span>HTTP/2 only</span>{/if}
      {#if f.network}<span>{f.network.label}</span>{/if}
      <span>{usedByWords(d.bindings.length, null)}</span>
    {/snippet}
    {#snippet primary()}
      <Button size="sm" disabled={busy} onclick={() => (addOpen = true)}>Add SNIs</Button>
    {/snippet}
    {#snippet menu()}
      <DropdownMenu.Item onSelect={() => setSearchParams({ find: '1', list: f.slug })}>
        Find more SNIs
      </DropdownMenu.Item>
      <DropdownMenu.Item onSelect={() => (renameOpen = true)}>Rename</DropdownMenu.Item>
      <DropdownMenu.Item onSelect={() => (removeOpen = true)}>Remove this list</DropdownMenu.Item>
    {/snippet}
  </PageHeader>

  <div class="space-y-6">
    <SniProblems {problems} {busy} {onFix} />

    <Card label="Transports using it" icon={Waypoints} count={d.bindings.length}>
      <div class="divide-y border-t p-4 sm:px-[18px]">
        {#each d.bindings as b (b.id)}
          <FamilyPort binding={b} router={f.target.kind === 'sni-router'} />
        {:else}
          <p class="text-muted-foreground text-sm">
            No transport uses it yet. Open a node's REALITY transport and choose Add an SNI list, or
            pick one under Settings below.
          </p>
        {/each}
      </div>
    </Card>

    <Card label="SNIs" icon={ListChecks} count={view.total}>
      {#snippet right()}
        <span class="flex flex-wrap justify-end gap-1.5" role="group" aria-label="Show">
          {#each SNI_GROUPS as g (g)}
            {#if view.counts[g] > 0}
              <Chip
                label={GROUP_LABEL[g]}
                count={view.counts[g]}
                tone={g === 'blocked' ? 'warn' : g === 'preferred' ? 'accent' : 'muted'}
                pressed={group === g}
                onclick={() => (group = group === g ? null : g)}
              />
            {/if}
          {/each}
        </span>
      {/snippet}
      {#if rows.length === 0}
        <p class="text-muted-foreground border-t px-4 py-4 text-sm">
          No SNIs yet. Add some, or find more its cover site serves.
        </p>
      {:else}
        <div class="border-t">
          <SniTable
            {rows}
            curated={read.curated}
            label={group ? GROUP_LABEL[group] : 'SNIs'}
            showList={false}
            onOpen={openSni}
            action={rowAction}
          />
        </div>
      {/if}
    </Card>

    <AdvancedFold label="What a member gets" hint="one sample member, on this list's transports">
      <MemberSample
        list={f.slug}
        onFix={(name) => {
          moving = [name];
          moveOpen = true;
        }}
      />
    </AdvancedFold>

    <AdvancedFold
      label="Settings"
      {changed}
      hint="on or off, network, HTTP/2, use it on a transport"
    >
      <div class="bg-card space-y-5 rounded-xl border p-4 text-sm sm:p-[18px]">
        <div class="flex items-start gap-3">
          <Switch
            id={`${uid}-enabled`}
            class="mt-0.5"
            disabled={busy}
            aria-describedby={`${uid}-enabled-help`}
            bind:checked={() => f.enabled, (v) => void setEnabled(v)}
          />
          <div>
            <label for={`${uid}-enabled`} class="font-medium">Use this list</label>
            <p id={`${uid}-enabled-help`} class="text-muted-foreground">
              {listSwitchLine(f.enabled)}
            </p>
          </div>
        </div>

        <div class="space-y-1">
          <label class="flex flex-wrap items-center gap-2">
            <span class="font-medium">Network</span>
            <select
              class={SELECT}
              value={f.network?.slug ?? ''}
              disabled={busy || f.bindings > 0}
              aria-describedby={`${uid}-network-help`}
              onchange={(e) => void setNetwork(e.currentTarget.value || null)}
            >
              <option value="">Anywhere</option>
              {#each networks.data?.networks ?? [] as n (n.slug)}
                <option value={n.slug}>{n.label}</option>
              {/each}
            </select>
          </label>
          <p id={`${uid}-network-help`} class="text-muted-foreground">
            {f.bindings > 0
              ? 'A transport uses this list. Stop managing its SNIs there to change the network.'
              : 'On a network, the cover site and every SNI must resolve inside it, and a transport using the list gets addresses only from it. Changing it checks every SNI again.'}
          </p>
        </div>

        <label class="flex items-start gap-2">
          <Checkbox
            class="mt-0.5"
            checked={f.requireH2}
            disabled={busy}
            onCheckedChange={(v) => void setRequireH2(v === true)}
          />
          <span>
            Only use SNIs the cover site serves over HTTP/2
            <span class="text-muted-foreground block">Changing it checks every SNI again.</span>
          </span>
        </label>

        <div class="space-y-2">
          <p class="font-medium">Use it on a transport</p>
          {#if !bindOpen}
            <p class="text-muted-foreground">
              Usually done with Add an SNI list on a node's REALITY transport. Here you can pick any
              REALITY transport with the same cover site.
            </p>
            <Button variant="outline" size="sm" disabled={busy} onclick={startBind}>
              Pick a transport
            </Button>
          {:else}
            <form
              class="bg-muted/30 flex flex-wrap items-end gap-3 rounded-md border p-3"
              onsubmit={(e) => {
                e.preventDefault();
                void bind();
              }}
            >
              <label>
                <span class="text-muted-foreground mb-1 block">Backend</span>
                <select bind:value={backendSlug} onchange={loadInbounds} class={SELECT}>
                  {#each backends as b (b.slug)}
                    <option value={b.slug}>{b.name}</option>
                  {/each}
                </select>
              </label>
              <label>
                <span class="text-muted-foreground mb-1 block">REALITY transport</span>
                <select bind:value={transportUuid} class={SELECT}>
                  {#each transports as i (i.uuid)}
                    <option value={i.uuid}>{i.tag}{i.target ? ` (${i.target})` : ''}</option>
                  {/each}
                </select>
              </label>
              <Button type="submit" size="sm" disabled={busy || !chosen}>Use it there</Button>
              <Button type="button" variant="ghost" size="sm" onclick={() => (bindOpen = false)}>
                Cancel
              </Button>
              {#if backendSlug && !busy && transports.length === 0}
                <p class="bg-warning-soft basis-full rounded-md px-3 py-2">
                  No REALITY transport has been read from this backend yet. Refresh it under Nodes,
                  then come back.
                </p>
              {/if}
              {#if chosen && chosen.names.length > 0}
                <div class="flex basis-full items-start gap-2">
                  <Checkbox id={`${uid}-take`} bind:checked={takeNames} />
                  <Label for={`${uid}-take`} class="leading-snug font-normal">
                    Take the {chosen.names.length === 1 ? 'SNI' : `${chosen.names.length} SNIs`} it lists
                    now into this list. They are checked against the cover site and stay on the transport.
                  </Label>
                </div>
              {/if}
              <p class="text-muted-foreground basis-full">
                The transport's cover site has to be this list's. Nothing is sent to the node yet.
              </p>
            </form>
          {/if}
        </div>
      </div>
    </AdvancedFold>
  </div>

  <AddSnisDialog bind:open={addOpen} {lists} listsHref={edgesPaths.sniLists()} preset={f.slug} />
  <AddSuggestionsDialog
    bind:open={suggestOpen}
    family={slug}
    label={f.label}
    onPort={d.bindings.length > 0}
  />
  <NameDialog
    bind:open={renameOpen}
    name={f.label}
    title={`Rename ${f.label}`}
    description="Only admins see this name. This page's address follows it, and the old address keeps working. Nothing is sent to a node."
    empty="Give the list a name."
    saved="List renamed"
    save={(label) =>
      updateFamily(slug, { label }).then((r) => {
        invalidateSni(qc);
        if (r.slug !== slug) here(r.slug);
      })}
    errorWords={(e) => sniErrorWords(codeOf(e))}
  />
{/if}

<FindMoreDialog
  open={find.value === '1'}
  onClose={() => setSearchParams({ find: null, list: null, network: null })}
/>
<MoveNameDialog bind:open={moveOpen} {slug} names={moving} />
<ConfirmDialog
  bind:open={retireOpen}
  title={`Retire ${retiring ?? 'this SNI'}?`}
  body={retireBody(drain)}
  confirmLabel="Retire"
  danger
  onConfirm={() => {
    retireOpen = false;
    const name = retiring;
    if (name) void run(() => actOnNames(slug, 'retire', [name]));
  }}
/>
<ConfirmDialog
  bind:open={removeOpen}
  title="Remove this list?"
  body="Stop managing its SNIs on every transport first."
  confirmLabel="Remove"
  danger
  onConfirm={remove}
/>
