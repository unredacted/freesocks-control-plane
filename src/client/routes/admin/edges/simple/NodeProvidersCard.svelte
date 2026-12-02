<script lang="ts">
  import MoreText from '../components/MoreText.svelte';
  /**
   * A node's addresses, by where they come from: its provider set (docs/edges.md §
   * "Provider sets"). One group per location: its name and provider (once),
   * how many addresses are in use and spare there, whether it cools after a
   * block, whether it is trusted yet, and under it that location's address
   * rows (the `rows` snippet: AddressRow, from NodeEdgesPanel). Addresses of
   * no listed location close the list. While the locations load, or when they
   * cannot be read, the rows are listed ungrouped so no address or action hides.
   * Then what members miss (a transport with no backup at another provider,
   * one whose locations all cool, one no location carries), and the addresses
   * still missing: added by automatic upkeep only when it is on for the node
   * (`upkeepAdds`), else the card says nothing adds them on their own.
   *
   * A location that holds an address of the node outside its set (the spare
   * of a re-protect that failed: the set changes only when a run goes live)
   * is listed after the set's locations ("Not in its locations"), saying why.
   *
   * Change: "Add a location" lists the locations that carry at least one of
   * the node's transports, the regions a load balancer account reaches that
   * are no location yet (`RegionPicks`: picking one makes the location), and
   * makes a new one from any account (another region, or any DNS zone a CDN
   * account reaches: `LocationPicker`); on a live enrolled node adding one
   * starts a run (new addresses, tested, reviewed when they are a new place)
   * whose progress opens. A WebSocket node is offered CDN accounts only: a
   * load balancer cannot front it (one it had from before reads "Not used").
   * Removing a location, like retiring or deleting one address, is in the
   * node's Technical details (Edges tab: relay/NodeLocationsCard.svelte and
   * each edge's menu); "Retire or remove" here (`onRetireRemove`) goes there.
   * "Change options" protects the node again with other provider options at
   * that location: every address is replaced, members move at go-live.
   *
   * Props:
   *   relay: { id, slug }      the origin
   *   busy: boolean            a run or a rotation holds the origin (no edits)
   *   onRunStarted: (runId) => void
   *   nameOf?: (listenerKey) => string    a transport in words
   *   upkeepAdds?: boolean     automatic upkeep provisions what the node lacks (upkeepAddsMissing)
   *   onRetireRemove?: () => void  opens Technical details at the Edges tab (absent: no button)
   */
  import { DIALOG_FIT, STICKY_FOOTER } from '../lib/dialogLayout';
  import { tick, type Snippet } from 'svelte';
  import { createMutation, useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import { Badge } from '@client/components/ui/badge';
  import { Button } from '@client/components/ui/button';
  import * as Dialog from '@client/components/ui/dialog';
  import { Skeleton } from '@client/components/ui/skeleton';
  import * as Select from '@client/components/ui/select';
  import { Label } from '@client/components/ui/label';
  import {
    changeProviderSet,
    invalidateRelay,
    providersQuery,
    relayProvidersQuery,
    reprotectRelay,
    templatesQuery,
  } from '@client/lib/edgesApi';
  import OptionFields from '../templates/OptionFields.svelte';
  import { asParams, type Params } from '../templates/params';
  import { optionProblems, optionSummary, overrides, pickBase, problemLine } from '../lib/options';
  import { focusFirstInvalid } from '../lib/focusInvalid';
  import InlineError from '@client/components/InlineError.svelte';
  import { EDGE_PROVIDER_META, accountFronts, frontsNode } from '@client/lib/edgeProviderMeta';
  import { codeExplain } from '@client/lib/edgeCodes';
  import LocationPicker from '../forms/LocationPicker.svelte';
  import RegionPicks from '../forms/RegionPicks.svelte';
  import type { ProviderSetView } from '@shared/contracts/edges';
  import AdminListState from '../../AdminListState.svelte';
  import CodeNote from '../components/CodeNote.svelte';
  import EdgeCostLine from '../components/EdgeCostLine.svelte';
  import ConfirmDialog from '../components/ConfirmDialog.svelte';
  import { edgeErrorIssue, edgeErrorMessage } from '../lib/edgeErrors';
  import { providerLabel } from '../lib/format';
  import { accountText, keepsWords } from './addressWords';
  import { providerPickWords } from './runWords';
  import StatusLine from './StatusLine.svelte';
  import PickWantDialog from './PickWantDialog.svelte';
  import { wantLine } from './pickWantWords';
  import RetireRemoveButton from './RetireRemoveButton.svelte';

  interface Props {
    /**
     * `wanted` + `follows`: how many addresses the node keeps in use, and
     * whether that follows its locations (lib/edges/poolCapacity.ts) so the
     * card can say it under the heading. Absent: nothing is said.
     */
    relay: { id: string; slug: string; wanted?: number; follows?: boolean };
    busy: boolean;
    onRunStarted: (runId: string) => void;
    /**
     * The node's address rows under a location (null: every address of no
     * location listed here; `known` = the locations listed).
     */
    rows?: Snippet<[string | null, string[]]>;
    /** A transport in words, by key. */
    nameOf?: (listenerKey: string) => string;
    /** Automatic upkeep provisions what the node lacks (`upkeepAddsMissing`). */
    upkeepAdds?: boolean;
    /** "Retire or remove": Technical details at the Edges tab, where those actions live. */
    onRetireRemove?: () => void;
  }
  let {
    relay,
    busy,
    onRunStarted,
    rows,
    nameOf,
    upkeepAdds = false,
    onRetireRemove,
  }: Props = $props();

  const uid = $props.id();
  const qc = useQueryClient();
  const setQ = relayProvidersQuery({
    slug: () => relay.slug,
    id: () => relay.id,
    rotating: () => busy,
  });
  const view = $derived(setQ.data ?? null);
  const words = $derived(view ? providerPickWords(view, { nameOf, upkeepAdds }) : null);

  /** The pick whose address count is being changed (the count dialog). */
  let wantFor = $state<ProviderSetView['picks'][number] | null>(null);
  let wantOpen = $state(false);
  let adding = $state(false);
  let chosen = $state<string[]>([]);
  /** The account a new location is being made in (the dialog's "New location"). */
  let newIn = $state<string | null>(null);
  const providers = providersQuery();
  const websocketNode = $derived(view?.websocketNode ?? false);
  const accounts = $derived(
    (providers.data?.accounts ?? []).filter(
      (a) => a.enabled && accountFronts(a) && frontsNode(a.provider, websocketNode),
    ),
  );
  const newAccount = $derived(accounts.find((a) => a.id === newIn) ?? null);
  /** The regions offered, by account (each account's own list). */
  const regionGroups = $derived.by(() => {
    const out: Array<{
      accountId: string;
      accountName: string;
      provider: ProviderSetView['regions'][number]['provider'];
      regions: Array<{ id: string; label: string; project?: string }>;
    }> = [];
    for (const r of view?.regions ?? []) {
      let g = out.find((x) => x.accountId === r.accountId);
      if (!g) {
        g = {
          accountId: r.accountId,
          accountName: r.accountName,
          provider: r.provider,
          regions: [],
        };
        out.push(g);
      }
      g.regions.push({ id: r.regionId, label: r.label, project: r.project });
    }
    return out;
  });
  function onNewLocation(id: string) {
    newIn = null;
    invalidateRelay(qc, relay.slug);
    chosen = [...chosen.filter((x) => x !== id), id];
  }
  const change = createMutation(() => ({
    mutationFn: (body: { add?: string[]; remove?: string[] }) => changeProviderSet(relay.id, body),
    onSuccess: (r) => {
      invalidateRelay(qc, relay.slug);
      adding = false;
      chosen = [];
      if (r.runId) {
        toast.success('Adding the location. New addresses are tested before members get them.');
        onRunStarted(r.runId);
      } else toast.success('Saved.');
    },
  }));
  const issue = $derived(change.error ? edgeErrorIssue(change.error) : null);

  // --- options of one pick (changing them protects the node again) --------------------------------
  const templatesQ = templatesQuery();
  function optionsOf(p: ProviderSetView['picks'][number]) {
    const schema = providers.data?.optionSchemas[p.provider];
    const account = providers.data?.accounts.find((a) => a.id === p.accountId);
    if (!schema || !account) return null;
    const location = account.locations.find((l) => l.id === p.locationId) ?? null;
    const base = pickBase(
      schema,
      templatesQ.data?.schemas[p.provider]?.defaults ?? {},
      templatesQ.data?.templates ?? [],
      account,
      location,
    );
    // What this node chose there: its stored options, less what it would get anyway.
    return {
      fields: schema.fields,
      base,
      chosen: overrides(asParams(p.options), base, schema.fields),
    };
  }
  let optionsFor = $state<ProviderSetView['picks'][number] | null>(null);
  let draft = $state<Params>({});
  let confirmOptions = $state(false);
  // An option out of its bounds: said beside the field, and here on "Front again".
  let optionsProblem = $state<string | null>(null);
  let optionsEl = $state<HTMLElement | null>(null);
  $effect(() => {
    void draft;
    optionsProblem = null;
  });
  async function askProtectAgain() {
    const problems = editing ? optionProblems(editing.fields, draft, editing.base) : [];
    if (problems.length > 0) {
      optionsProblem = problems.map(problemLine).join(' ');
      await tick();
      focusFirstInvalid(optionsEl);
      return;
    }
    confirmOptions = true;
  }
  const editing = $derived(optionsFor ? optionsOf(optionsFor) : null);
  function openOptions(p: ProviderSetView['picks'][number]) {
    optionsFor = p;
    draft = optionsOf(p)?.chosen ?? {};
  }
  const reprotect = createMutation(() => ({
    mutationFn: (v: { locationId: string; values: Params }) =>
      reprotectRelay(relay.id, 'replace_all', { [v.locationId]: v.values }),
    onSuccess: (r) => {
      invalidateRelay(qc, relay.slug);
      optionsFor = null;
      toast.success('Fronting the node again with the new options.');
      onRunStarted(r.runId);
    },
    onError: (e) => toast.error(edgeErrorMessage(e)),
  }));
</script>

<section aria-labelledby={`${uid}-providers`}>
  <div class="mb-3 flex flex-wrap items-center justify-between gap-2">
    <h3 id={`${uid}-providers`} class="text-sm font-semibold">Addresses</h3>
    <div class="flex flex-wrap items-center gap-2">
      {#if onRetireRemove}
        <RetireRemoveButton onclick={onRetireRemove} />
      {/if}
      {#if view}
        <Button
          size="sm"
          variant="outline"
          class="h-11 sm:h-8"
          disabled={busy || change.isPending}
          onclick={() => (adding = true)}
        >
          Add a location
        </Button>
      {/if}
    </div>
  </div>
  {#if relay.follows && relay.wanted !== undefined}
    <p class="text-muted-foreground -mt-1 mb-3 text-sm">
      {keepsWords(relay.wanted)}
    </p>
  {/if}
  {#if setQ.isPending || setQ.isError || !view || !words}
    <!-- The addresses never wait for the locations: while those load, or when
         they cannot be read, every address is listed ungrouped with its actions. -->
    {#if setQ.isPending}
      <p class="text-muted-foreground mb-2 text-xs" role="status">Loading the locations…</p>
    {:else}
      <AdminListState error={setQ.error} onRetry={() => void setQ.refetch()} />
    {/if}
    {#if rows}
      {@const all = rows}
      <div class="mt-2 rounded-lg border px-3">{@render all(null, [])}</div>
    {:else if setQ.isPending}
      <Skeleton class="h-16 w-full" />
    {/if}
  {:else}
    {@const known = [...view.picks, ...view.outside].map((x) => x.locationId)}
    <div class="divide-y rounded-lg border">
      {#if view.picks.length === 0}
        <p class="text-muted-foreground px-3 py-2.5 text-sm">
          <MoreText
            text="No location recorded for this node yet. Automatic work may use any trusted location."
          />
        </p>
      {/if}
      {#each view.picks as p (p.locationId)}
        {@const line = words.picks.find((x) => x.locationId === p.locationId)}
        {@const o = optionsOf(p)}
        {@const used = frontsNode(p.provider, websocketNode)}
        <div class="px-3 py-2.5">
          <div class="flex flex-wrap items-start justify-between gap-x-3 gap-y-1">
            <div class="min-w-0 space-y-0.5">
              <p class="flex flex-wrap items-center gap-x-2 gap-y-1 text-sm">
                <span class="font-medium">{p.label}</span>
                <span class="text-muted-foreground">{accountText(p.accountName, p.provider)}</span>
                {#if !p.qualified}<Badge variant="muted">Not trusted yet</Badge>{/if}
                {#if !p.usable}<Badge variant="warning">Off</Badge>{/if}
                {#if !used}
                  <Badge variant="muted" title={codeExplain('l4_not_for_websocket')}>
                    Not used
                  </Badge>
                {/if}
                {#if line?.counts}
                  <span class="text-muted-foreground text-xs">{line.counts}</span>
                {/if}
              </p>
              <p class="text-muted-foreground text-xs">
                {#if used && p.carries.length > 0}
                  {wantLine(p.want, p.carries, nameOf)}
                  <button
                    type="button"
                    class="text-primary min-h-11 underline-offset-2 hover:underline disabled:opacity-50 sm:min-h-0"
                    disabled={busy}
                    onclick={() => {
                      wantFor = p;
                      wantOpen = true;
                    }}
                  >
                    Change
                  </button>
                {/if}
                {#if o && used}
                  {@const said = optionSummary(o.fields, o.chosen)}
                  {#if p.carries.length > 0}<span aria-hidden="true">{' · '}</span>{/if}
                  {said.length > 0 ? `Options: ${said.join(', ')}.` : "The location's defaults."}
                  <button
                    type="button"
                    class="text-primary min-h-11 underline-offset-2 hover:underline disabled:opacity-50 sm:min-h-0"
                    disabled={busy || reprotect.isPending}
                    onclick={() => openOptions(p)}
                  >
                    Change options
                  </button>
                {/if}
              </p>
              {#if line?.cooling}<p class="text-xs">{line.cooling}</p>{/if}
              {#if line?.refused}<StatusLine status={line.refused} headlineClass="text-xs" />{/if}
            </div>
          </div>
          {@render rows?.(p.locationId, known)}
        </div>
      {/each}
      {#each view.outside as o (o.locationId)}
        {@const line = words.outside.find((x) => x.locationId === o.locationId)}
        <div class="px-3 py-2.5">
          <p class="flex flex-wrap items-center gap-x-2 gap-y-1 text-sm">
            <span class="font-medium">{o.label}</span>
            <span class="text-muted-foreground">{accountText(o.accountName, o.provider)}</span>
            <Badge variant="muted">Not in its locations</Badge>
            {#if !o.qualified}<Badge variant="muted">Not trusted yet</Badge>{/if}
          </p>
          <p class="text-muted-foreground text-xs">{line?.counts} {line?.why}</p>
          {@render rows?.(o.locationId, known)}
        </div>
      {/each}
      {#if rows}
        <!-- Addresses of no listed location (an import, or one from before locations). -->
        {@const rest = rows}
        <div class="px-3 empty:hidden">{@render rest(null, known)}</div>
      {/if}
    </div>
    {#if words.notes.length > 0 || issue || change.error}
      <div class="mt-2 space-y-1">
        {#each words.notes as note (note.headline)}
          <StatusLine status={note} headlineClass="text-muted-foreground text-sm" />
        {/each}
        {#if issue}<CodeNote {issue} />{:else if change.error}<p class="text-destructive text-sm">
            {edgeErrorMessage(change.error)}
          </p>{/if}
      </div>
    {/if}
  {/if}
</section>

<Dialog.Root bind:open={adding}>
  <Dialog.Content class={`${DIALOG_FIT} ${newIn ? 'sm:max-w-2xl' : 'sm:max-w-lg'}`}>
    <Dialog.Header>
      <Dialog.Title>Add a location</Dialog.Title>
      <Dialog.Description>
        The node gets addresses there too, tested before members get them. A location at another
        provider gives members a backup.
        {#if websocketNode}
          A WebSocket node takes CDN locations only.
        {/if}
      </Dialog.Description>
    </Dialog.Header>
    <fieldset class="space-y-1.5">
      <legend class="sr-only">Locations</legend>
      {#each view?.available ?? [] as a (a.locationId)}
        <label
          class="has-[:checked]:border-primary has-[:checked]:bg-primary/5 flex cursor-pointer items-start gap-2 rounded-md border px-2 py-1.5"
        >
          <input
            type="checkbox"
            class="accent-primary mt-1"
            checked={chosen.includes(a.locationId)}
            onchange={(e) =>
              (chosen = e.currentTarget.checked
                ? [...chosen, a.locationId]
                : chosen.filter((x) => x !== a.locationId))}
          />
          <span class="min-w-0">
            <span class="block text-sm">{a.label}</span>
            <span class="text-muted-foreground block text-xs">
              {a.accountName}, {providerLabel(a.provider)}{a.qualified
                ? ''
                : '. Not trusted until its first address is tested.'}
            </span>
            <EdgeCostLine accountId={a.accountId} locationId={a.locationId} each />
          </span>
        </label>
      {/each}
      {#if (view?.available ?? []).length === 0 && regionGroups.length === 0}
        <p class="text-muted-foreground text-sm">
          No other location carries a transport of this node yet. Make one below.
        </p>
      {/if}
    </fieldset>
    {#each regionGroups as g (g.accountId)}
      <div class="space-y-1">
        <p class="text-sm font-medium">
          {g.accountName}
          <span class="text-muted-foreground font-normal">{providerLabel(g.provider)}</span>
        </p>
        <RegionPicks
          accountId={g.accountId}
          provider={g.provider}
          regions={g.regions}
          disabled={change.isPending}
          onPicked={onNewLocation}
          onRefreshed={() => invalidateRelay(qc, relay.slug)}
        />
      </div>
    {/each}
    <div class="space-y-2 border-t pt-3">
      <div class="space-y-1.5">
        <Label for={`${uid}-new-in`}>New location in</Label>
        <Select.Root
          type="single"
          value={newIn ?? ''}
          onValueChange={(v: string) => (newIn = v || null)}
          disabled={change.isPending}
        >
          <Select.Trigger id={`${uid}-new-in`} class="w-full">
            {newAccount ? newAccount.name : 'Choose an account'}
          </Select.Trigger>
          <Select.Content>
            {#each accounts as a (a.id)}
              <Select.Item value={a.id} label={a.name}>
                {a.name}
                <span class="text-muted-foreground text-xs">
                  {providerLabel(a.provider)}{EDGE_PROVIDER_META[a.provider].layer === 'l7'
                    ? ', any zone it reaches'
                    : ', another region'}
                </span>
              </Select.Item>
            {/each}
          </Select.Content>
        </Select.Root>
      </div>
      {#if newAccount}
        {#key newAccount.id}
          <LocationPicker
            accountId={newAccount.id}
            provider={newAccount.provider}
            onCreated={onNewLocation}
            onCancel={() => (newIn = null)}
          />
        {/key}
      {/if}
    </div>
    <Dialog.Footer class={STICKY_FOOTER}>
      <Button
        class="h-11 sm:h-8"
        disabled={chosen.length === 0 || change.isPending}
        onclick={() => change.mutate({ add: chosen })}
      >
        {change.isPending ? 'Adding' : 'Add'}
      </Button>
      <Button variant="outline" class="h-11 sm:h-8" onclick={() => (adding = false)}>Cancel</Button>
    </Dialog.Footer>
  </Dialog.Content>
</Dialog.Root>

<Dialog.Root
  open={optionsFor !== null}
  onOpenChange={(v) => {
    if (!v) optionsFor = null;
  }}
>
  <Dialog.Content class={`${DIALOG_FIT} sm:max-w-2xl`}>
    <Dialog.Header>
      <Dialog.Title>Options at {optionsFor?.label ?? 'this location'}</Dialog.Title>
      <Dialog.Description>
        What this node's addresses there are built with. Saving fronts the node again with all new
        addresses, and members move at go-live. Current addresses keep their options until then.
      </Dialog.Description>
    </Dialog.Header>
    {#if editing}
      <div bind:this={optionsEl}>
        <OptionFields
          fields={editing.fields}
          values={draft}
          base={editing.base}
          baseWord="the location's defaults"
          prominentFirst
          onchange={(next) => (draft = overrides(next, editing.base, editing.fields))}
        />
      </div>
    {/if}
    {#if optionsProblem}<InlineError message={optionsProblem} />{/if}
    <Dialog.Footer class={STICKY_FOOTER}>
      <Button
        class="h-11 sm:h-8"
        disabled={reprotect.isPending}
        onclick={() => void askProtectAgain()}
      >
        Front again with these
      </Button>
      <Button variant="outline" class="h-11 sm:h-8" onclick={() => (optionsFor = null)}>
        Cancel
      </Button>
    </Dialog.Footer>
  </Dialog.Content>
</Dialog.Root>

<PickWantDialog
  bind:open={wantOpen}
  relayId={relay.id}
  relaySlug={relay.slug}
  pick={wantFor}
  {nameOf}
/>

<ConfirmDialog
  bind:open={confirmOptions}
  title="Front the node again?"
  body="New addresses are made everywhere and tested. Members keep what they have until the new ones go live, then the old ones drain."
  confirmLabel="Front again"
  onConfirm={async () => {
    if (optionsFor)
      await reprotect.mutateAsync({
        locationId: optionsFor.locationId,
        values: $state.snapshot(draft),
      });
  }}
/>
