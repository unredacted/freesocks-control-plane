<script lang="ts">
  /**
   * Every action on ONE edge, as a dropdown: used by the edges table rows
   * (`variant="row"`, an icon trigger) and by the edge drawer footer
   * (`variant="drawer"`: the one fix the address's state calls for as a button,
   * `primaryAction`, then a "More" menu with the rest). Dialogs are mounted only while open.
   *
   * This is where ONE address is taken out of use or deleted (the node page's
   * Addresses list sends operators here with "Retire or remove"): Unpublish
   * keeps it as a standby, Retire drains it then deletes it, Delete removes an
   * address that is not in use (a retiring one early: members who have not
   * refreshed lose it, worded by drainWords.ts `endNowWords`).
   *
   * Props:
   *   origin: OriginAdmin
   *   edge: EdgeAdmin
   *   variant?: 'row' | 'drawer'
   *   onOpenEdge?: (edgeId) => void            "Live" opens the drawer (row variant)
   *   onRotationStarted: (rotationId) => void
   */
  import Ellipsis from '@lucide/svelte/icons/ellipsis';
  import type { EdgeAdmin, OriginAdmin } from '@shared/contracts/edges';
  import { Button } from '@client/components/ui/button';
  import { Checkbox } from '@client/components/ui/checkbox';
  import { Label } from '@client/components/ui/label';
  import * as DropdownMenu from '@client/components/ui/dropdown-menu';
  import {
    deleteEdge,
    edgeKeys,
    endSimulatedBlock,
    invalidateEdge,
    invalidateOverview,
    invalidateProbes,
    relaySimulationsQuery,
    probeEdge,
    qualifyEdge,
    resolveEdgeOperator,
    retryDestroyEdge,
    unpublishEdge,
    type ResolveOperatorAction,
  } from '@client/lib/edgesApi';
  import { codeLabel } from '@client/lib/edgeCodes';
  import KeyValue from '../components/KeyValue.svelte';
  import PublishDialog from '../forms/PublishDialog.svelte';
  import ActionConfirm from './ActionConfirm.svelte';
  import ProviderAnswer from '../components/ProviderAnswer.svelte';
  import ReplaceDialog from './ReplaceDialog.svelte';
  import SimulateBlockDialog from './SimulateBlockDialog.svelte';
  import { relayAction } from './actions.svelte';
  import { edgeAddress, edgePrimaryFix, operatorFactsRows } from './relayLogic';
  import { endNowWords } from '../simple/drainWords';

  interface Props {
    relay: OriginAdmin;
    edge: EdgeAdmin;
    variant?: 'row' | 'drawer';
    onOpenEdge?: (edgeId: string) => void;
    onRotationStarted: (rotationId: string) => void;
  }
  let { relay, edge, variant = 'row', onOpenEdge, onRotationStarted }: Props = $props();

  const act = relayAction(() => relay.slug);

  const published = $derived(edge.publication === 'published');
  const canPublish = $derived(edge.publication === 'unpublished' && edge.status === 'active');
  const needsOperator = $derived(edge.status === 'needs_operator');
  const canRetryDestroy = $derived(
    !published && ['destroying', 'failed', 'cancelled'].includes(edge.status),
  );
  const gone = $derived(edge.status === 'destroyed');
  // Retiring (drained after an unpublish or a replace): Delete ends its drain early.
  const draining = $derived(edge.publication === 'draining' && edge.status !== 'destroying');
  const name = $derived(edgeAddress(edge) || edge.name);
  const endNow = $derived(endNowWords(edge, name));
  // Test block evidence (a test deployment only): offered while the origin's view says available.
  const simulations = relaySimulationsQuery({ slug: () => relay.slug, id: () => relay.id });
  // Only where the detector looks: an enabled origin that is not being deleted.
  const simulatorOn = $derived(
    simulations.data?.available === true && relay.enabled && !relay.deleting,
  );
  const testBlockLive = $derived((simulations.data?.live ?? []).some((s) => s.edgeId === edge.id));
  /** The one fix the drawer shows as a button (relayLogic.ts `edgePrimaryFix`). */
  const primary = $derived.by((): { label: string; run: () => void } | null => {
    switch (edgePrimaryFix(edge)) {
      case 'forget':
        return { label: 'Forget it', run: () => (resolveAction = 'forget') };
      case 'destroy':
        return { label: 'Destroy at the provider', run: () => (resolveAction = 'destroy') };
      case 'replace':
        return { label: 'Replace', run: () => (replaceKind = 'rotate') };
      case 'publish':
        return { label: 'Put in use', run: () => (publishOpen = true) };
      case 'retry_destroy':
        return { label: 'Retry destroy', run: retryDestroy };
      default:
        return null;
    }
  });

  let publishOpen = $state(false);
  let simulateOpen = $state(false);
  let unpublishOpen = $state(false);
  let keepActive = $state(true);
  let deleteOpen = $state(false);
  let replaceKind = $state<'rotate' | 'burn' | null>(null);
  let resolveAction = $state<ResolveOperatorAction | null>(null);

  const RESOLVE_COPY: Record<
    ResolveOperatorAction,
    { title: string; body: string; confirm: string; danger: boolean; done: string }
  > = {
    destroy: {
      title: 'Destroy this address at the provider?',
      body: 'FCP runs the destroy again from the start, using its record of what it created. Choose this when the resources below still exist and should go.',
      confirm: 'Destroy',
      danger: true,
      done: 'Destroy restarted.',
    },
    reactivate: {
      title: 'Use this address again?',
      body: 'Choose this when you checked the provider and the resource is fine. It becomes a spare that members do not get yet. No provider call is made.',
      confirm: 'Reactivate',
      danger: false,
      done: 'Back as a spare.',
    },
    forget: {
      title: 'Forget this address without calling the provider?',
      body: 'Choose this only after removing the resources below at the provider by hand. FCP marks the address destroyed and makes no call. Anything left keeps running and billing without FCP knowing.',
      confirm: 'Forget',
      danger: true,
      done: 'Address forgotten.',
    },
  };

  /** The three ways out of "FCP stopped", each with what it leaves behind. */
  const RESOLVE_ITEMS: { action: ResolveOperatorAction; label: string; hint: string }[] = [
    {
      action: 'destroy',
      label: 'Destroy at the provider',
      hint: 'FCP deletes what it built there.',
    },
    { action: 'reactivate', label: 'Use it again', hint: 'Back as a spare. No provider call.' },
    { action: 'forget', label: 'Forget it', hint: 'Only once nothing is left at the provider.' },
  ];

  function qualify(): void {
    act.mutate({
      run: () => qualifyEdge(edge.id),
      success: 'The front passed the end-to-end check.',
      also: (qc) => invalidateEdge(qc, edge.id),
    });
  }
  function probe(): void {
    act.mutate({
      run: () => probeEdge(edge.id),
      success: (res: { runIds: string[] }) =>
        res.runIds.length > 0
          ? `${res.runIds.length} probe run(s) requested. Results in a minute or two.`
          : 'No probe started. Check that a probe source is on and the hourly budget is not used up.',
      also: invalidateProbes,
    });
  }
  function endTestBlock(): void {
    act.mutate({
      run: () => endSimulatedBlock(edge.id),
      success: 'Test block ended.',
      also: (qc) => {
        void qc.invalidateQueries({ queryKey: edgeKeys.relaySimulations(relay.slug) });
        invalidateOverview(qc);
      },
    });
  }
  function retryDestroy(): void {
    act.mutate({
      run: () => retryDestroyEdge(edge.id),
      success: 'Destroy will be tried again.',
      also: (qc) => invalidateEdge(qc, edge.id),
    });
  }
</script>

<!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_static_element_interactions -->
<span class="inline-flex flex-wrap items-center gap-2" onclick={(e) => e.stopPropagation()}>
  {#if variant === 'drawer' && primary}
    <Button size="sm" disabled={act.isPending} onclick={primary.run}>{primary.label}</Button>
  {/if}
  <DropdownMenu.Root>
    <DropdownMenu.Trigger>
      {#snippet child({ props })}
        {#if variant === 'row'}
          <Button {...props} variant="ghost" size="icon" aria-label={`Actions for address ${name}`}>
            <Ellipsis />
          </Button>
        {:else}
          <Button {...props} variant="outline" size="sm">{primary ? 'More' : 'Actions'}</Button>
        {/if}
      {/snippet}
    </DropdownMenu.Trigger>
    <DropdownMenu.Content align="end" class="w-56">
      {#if canPublish}
        <DropdownMenu.Item onSelect={() => (publishOpen = true)}>Put in use</DropdownMenu.Item>
      {/if}
      {#if published}
        <DropdownMenu.Item onSelect={() => (replaceKind = 'rotate')}>Replace</DropdownMenu.Item>
        <DropdownMenu.Item onSelect={() => (replaceKind = 'burn')}>
          Replace now, it is blocked
        </DropdownMenu.Item>
        <DropdownMenu.Item
          onSelect={() => {
            keepActive = true;
            unpublishOpen = true;
          }}
        >
          Take out of use (keep as a spare)
        </DropdownMenu.Item>
        <DropdownMenu.Item
          variant="destructive"
          onSelect={() => {
            keepActive = false;
            unpublishOpen = true;
          }}
        >
          Retire (keep up for a while, then delete)
        </DropdownMenu.Item>
      {/if}
      {#if edge.layer === 'l7' && !gone}
        <DropdownMenu.Item onSelect={qualify} disabled={act.isPending}>
          Test the front
        </DropdownMenu.Item>
      {/if}
      {#if variant === 'row' && onOpenEdge}
        <DropdownMenu.Item onSelect={() => onOpenEdge?.(edge.id)}>
          Live view and details
        </DropdownMenu.Item>
      {/if}
      {#if !gone}
        <DropdownMenu.Item onSelect={probe} disabled={act.isPending}>Check now</DropdownMenu.Item>
      {/if}
      {#if testBlockLive}
        <DropdownMenu.Item onSelect={endTestBlock} disabled={act.isPending}>
          End test block
        </DropdownMenu.Item>
      {:else if simulatorOn && published}
        <DropdownMenu.Item onSelect={() => (simulateOpen = true)}>
          Simulate a block (test)
        </DropdownMenu.Item>
      {/if}
      {#if canRetryDestroy}
        <DropdownMenu.Item onSelect={retryDestroy} disabled={act.isPending}>
          Retry destroy
        </DropdownMenu.Item>
      {/if}
      {#if needsOperator}
        <DropdownMenu.Separator />
        <!-- A label needs its group: bits-ui throws at render without one. -->
        <DropdownMenu.Group>
          <DropdownMenu.Label>FCP stopped: you decide</DropdownMenu.Label>
          {#each RESOLVE_ITEMS as it (it.action)}
            <DropdownMenu.Item
              variant={it.action === 'forget' ? 'destructive' : 'default'}
              onSelect={() => (resolveAction = it.action)}
            >
              <span class="flex flex-col items-start">
                <span>{it.label}</span>
                <span class="text-muted-foreground text-xs">{it.hint}</span>
              </span>
            </DropdownMenu.Item>
          {/each}
        </DropdownMenu.Group>
      {/if}
      {#if !gone}
        <DropdownMenu.Separator />
        <DropdownMenu.Item
          variant="destructive"
          disabled={published}
          onSelect={() => (deleteOpen = true)}
        >
          {published ? 'Delete (unpublish first)' : draining ? endNow.label : 'Delete'}
        </DropdownMenu.Item>
      {/if}
    </DropdownMenu.Content>
  </DropdownMenu.Root>

  {#if publishOpen}
    <PublishDialog
      bind:open={publishOpen}
      relayId={relay.id}
      relaySlug={relay.slug}
      edgeId={edge.id}
      onStarted={onRotationStarted}
    />
  {/if}

  {#if simulateOpen}
    <SimulateBlockDialog {relay} {edge} onClose={() => (simulateOpen = false)} />
  {/if}

  {#if replaceKind}
    <ReplaceDialog
      open={true}
      kind={replaceKind}
      {relay}
      {edge}
      onClose={() => (replaceKind = null)}
      onStarted={onRotationStarted}
    />
  {/if}

  {#if unpublishOpen}
    <ActionConfirm
      bind:open={unpublishOpen}
      title={keepActive ? `Take ${name} out of use?` : `Retire ${name}?`}
      body="New subscriptions stop using this address at once. Members who have it keep working until their app refreshes. If it is the last address in use, members on this node lose service until another is put in use."
      confirmLabel={keepActive ? 'Take out of use' : 'Retire'}
      danger
      run={() =>
        act.mutateAsync({
          run: () => unpublishEdge(edge.id, keepActive),
          success: keepActive
            ? 'Taken out of use. It is a spare now.'
            : 'Retiring. It drains, then FCP deletes it.',
          also: (qc) => invalidateEdge(qc, edge.id),
          quiet: true,
        })}
    >
      <div class="flex items-start gap-2">
        <Checkbox id={`keep-${edge.id}`} bind:checked={keepActive} class="mt-0.5" />
        <div>
          <Label for={`keep-${edge.id}`}>Keep it as a spare</Label>
          <p class="text-xs text-muted-foreground">
            If on, the address stays and can be put in use again at once. If off, it is kept up for
            the node's retiring time and then deleted.
          </p>
        </div>
      </div>
    </ActionConfirm>
  {/if}

  {#if resolveAction}
    {@const copy = RESOLVE_COPY[resolveAction]}
    {@const action = resolveAction}
    <ActionConfirm
      open={true}
      title={copy.title}
      body={copy.body}
      confirmLabel={copy.confirm}
      danger={copy.danger}
      onClose={() => (resolveAction = null)}
      run={() =>
        act.mutateAsync({
          run: () => resolveEdgeOperator(edge.id, action),
          success: copy.done,
          also: (qc) => invalidateEdge(qc, edge.id),
          quiet: true,
        })}
    >
      <KeyValue
        title="What FCP saw"
        description={edge.failure?.code
          ? `FCP stopped because: ${codeLabel(edge.failure.code)}.`
          : 'FCP could not tell if its last call worked, so it stopped.'}
        rows={operatorFactsRows(edge)}
        columns={1}
      />
      <ProviderAnswer detail={edge.failure?.detail} names />
    </ActionConfirm>
  {/if}

  {#if deleteOpen}
    <ActionConfirm
      bind:open={deleteOpen}
      title={draining ? endNow.title : `Delete address ${name}?`}
      body={draining
        ? endNow.body
        : edge.managed
          ? 'FCP destroys the provider resources of this address and removes it from the node. This cannot be undone.'
          : 'FCP does not manage this address, so nothing is destroyed at the provider. It is only removed from the node.'}
      typed={name}
      confirmLabel={draining ? endNow.label : 'Delete address'}
      danger
      run={() =>
        act.mutateAsync({
          run: () => deleteEdge(edge.id),
          success: draining ? endNow.done : 'Address deleted.',
          also: (qc) => invalidateEdge(qc, edge.id),
          quiet: true,
        })}
    />
  {/if}
</span>
