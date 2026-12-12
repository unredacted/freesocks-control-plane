<script lang="ts" module>
  import type { EdgeAdmin } from '@shared/contracts/edges';
  import type { SeenRow, WayState } from '../lib/waysWords';

  /** The open way in, as the panel shows it. */
  export type PanelWay =
    | {
        kind: 'address';
        edge: EdgeAdmin;
        title: string;
        state: WayState;
        /** "In use for 6 d", "Deleted in 3 h". */
        stateLine: string;
        provider: string | null;
        serves: string | null;
        /** "7 min ago", "Not tested yet"; null leaves the row out. */
        tested: { text: string; warn: boolean } | null;
        appCheck: string | null;
        /** "Only for Iran, Russia" (an address handed to some countries only). */
        only: string | null;
        /** "Trusted" / "Open" while address lanes are on. */
        lane: string | null;
        seen: SeenRow[];
        /** A spare of the same transport, ready to take over. */
        spareReady: string | null;
      }
    | {
        kind: 'direct';
        address: string | null;
        /** Members are given the node's own address (it is not fronted). */
        given: boolean;
        serves: string[];
        seen: SeenRow[];
      };

  /** What the panel's buttons may do; an absent one is not offered. */
  export interface PanelActions {
    replace?: () => void;
    replaceNow?: () => void;
    retire?: () => void;
    takeOut?: () => void;
    putInUse?: () => void;
    test?: () => void;
    keep?: () => void;
    deleteNow?: { label: string; run: () => void };
    check?: () => void;
    checking?: boolean;
    /** One session through it with FCP's own app (an L4 address, when the check is set up). */
    appCheck?: () => void;
    front?: () => void;
    detailsHref?: string;
  }
</script>

<script lang="ts">
  /**
   * The selected route. Keep the address, actions and country checks together,
   * with a direct link to its technical details.
   *
   * Props: way (PanelWay), actions (PanelActions), busy (a run holds the node)
   */
  import Ellipsis from '@lucide/svelte/icons/ellipsis';
  import Link from '@client/components/Link.svelte';
  import { Button } from '@client/components/ui/button';
  import * as DropdownMenu from '@client/components/ui/dropdown-menu';
  import { countryName } from '@client/lib/countries';
  import { cn } from '@client/lib/utils';
  import CopyButton from '../../edges/components/CopyButton.svelte';
  import { addressForms } from '../../edges/simple/addressWords';
  import Card from '../ui/Card.svelte';
  import KvRow from '../ui/KvRow.svelte';
  import Flag from '../ui/Flag.svelte';
  import StatusPill from '../ui/StatusPill.svelte';
  import { WAY_STATES, WAYS_WORDS, type WayTone } from '../lib/waysWords';

  interface Props {
    way: PanelWay;
    actions: PanelActions;
    busy?: boolean;
  }
  let { way, actions, busy = false }: Props = $props();

  const TEXT: Record<WayTone, string> = {
    ok: 'text-success',
    warn: 'text-warning',
    bad: 'text-destructive',
    idle: 'text-muted-foreground',
  };
  const forms = $derived(way.kind === 'address' ? addressForms(way.edge) : null);
  const KEY = '78px';
</script>

{#snippet spareFoot()}{way.kind === 'address' ? way.spareReady : ''}{/snippet}

<Card
  label={way.kind === 'address' ? way.title : WAYS_WORDS.direct}
  level={3}
  class="min-w-0 [overflow-wrap:anywhere]"
  foot={way.kind === 'address' && way.spareReady ? spareFoot : undefined}
>
  {#snippet right()}
    {#if way.kind === 'address'}
      <StatusPill kind={WAY_STATES[way.state].kind} label={WAY_STATES[way.state].label} />
    {:else if actions.check}
      <Button size="sm" variant="outline" disabled={actions.checking} onclick={actions.check}>
        {actions.checking ? 'Checking…' : 'Check now'}
      </Button>
    {/if}
  {/snippet}

  {#if way.kind === 'address' && forms}
    <KvRow label="Address" keyWidth={KEY}>
      <span class="flex min-w-0 items-center gap-1">
        <span class="break-all font-mono text-[13px]" title={forms.main}>{forms.main}</span>
        <CopyButton value={forms.main} label="Copy address" />
      </span>
    </KvRow>
    {@render buttons()}
    {#each forms.others as other (other)}
      <KvRow label="Also" keyWidth={KEY}>
        <span class="break-all font-mono text-[13px]">{other}</span>
      </KvRow>
    {/each}
    {#if way.provider}<KvRow label="Provider" keyWidth={KEY}>{way.provider}</KvRow>{/if}
    {#if way.state === 'retiring'}
      <KvRow label="Ends" keyWidth={KEY}>{way.stateLine}</KvRow>
    {/if}
    {#if way.serves}<KvRow label="Serves" keyWidth={KEY}>{way.serves}</KvRow>{/if}
    {#if way.only}<KvRow label="Given" keyWidth={KEY}>{way.only}</KvRow>{/if}
    {#if way.lane}<KvRow label="Lane" keyWidth={KEY}>{way.lane}</KvRow>{/if}
    {#if way.tested}
      <KvRow label="Tested" keyWidth={KEY}>
        <span class={cn(way.tested.warn && 'text-warning')}>{way.tested.text}</span>
      </KvRow>
    {/if}
    {#if way.appCheck}<KvRow label="App check" keyWidth={KEY}>{way.appCheck}</KvRow>{/if}
  {:else if way.kind === 'direct'}
    <KvRow label="Address" keyWidth={KEY}>
      {#if way.address}
        <span class="flex min-w-0 items-center gap-1">
          <span class="break-all font-mono text-[13px]">{way.address}</span>
          <CopyButton value={way.address} label="Copy address" />
        </span>
      {:else}
        <span class="text-muted-foreground">Not known</span>
      {/if}
    </KvRow>
    <KvRow label="Serves" keyWidth={KEY}>
      {way.serves.length > 0 ? way.serves.join(', ') : WAYS_WORDS.directOnly(0)}
    </KvRow>
  {/if}

  {#if way.seen.length > 0}
    <div class="border-border/70 border-t px-4 py-3 sm:px-[18px]">
      <h4 class="text-muted-foreground m-0 mb-2 text-xs font-medium">{WAYS_WORDS.seenFrom}</h4>
      <ul
        class={cn(
          'm-0 grid list-none gap-x-4 gap-y-1.5 p-0 md:grid-cols-2',
          way.kind === 'address' ? 'xl:grid-cols-1' : 'xl:grid-cols-4',
        )}
        data-testid="address-seen"
      >
        {#each way.seen as s (s.country)}
          <li class="flex min-w-0 flex-wrap items-center gap-x-2 text-[13px]">
            <Flag code={s.country} decorative />
            <span class="text-muted-foreground">{countryName(s.country, 'en')}</span>
            <b class={cn('font-semibold', TEXT[s.tone])}>{s.label}</b>
            {#if s.detail}<span class="text-muted-foreground text-xs">{s.detail}</span>{/if}
          </li>
        {/each}
      </ul>
    </div>
  {/if}

  {#if actions.detailsHref}
    <Link
      href={actions.detailsHref}
      class="text-primary flex min-h-11 items-center border-t px-4 text-[13px] font-semibold hover:underline sm:px-[18px]"
    >
      All details
    </Link>
  {/if}
</Card>

{#snippet buttons()}
  <div class="border-border/70 flex flex-wrap items-center gap-2 border-t px-4 py-3 sm:px-[18px]">
    {#if actions.replace}
      <Button size="sm" disabled={busy} onclick={actions.replace}>Replace</Button>
    {/if}
    {#if actions.putInUse}
      <Button size="sm" disabled={busy} onclick={actions.putInUse}>Put in use</Button>
    {/if}
    {#if actions.test}
      <Button size="sm" variant={actions.putInUse ? 'outline' : 'default'} onclick={actions.test}>
        Test it
      </Button>
    {/if}
    {#if actions.keep}
      <Button size="sm" onclick={actions.keep}>Keep as a spare</Button>
    {/if}
    {#if actions.front}
      <Button size="sm" onclick={actions.front}>{WAYS_WORDS.frontThis}</Button>
    {/if}
    {#if actions.check}
      <Button size="sm" variant="outline" disabled={actions.checking} onclick={actions.check}>
        {actions.checking ? 'Checking…' : 'Check now'}
      </Button>
    {/if}
    {#if actions.retire}
      <Button size="sm" variant="ghost" disabled={busy} onclick={actions.retire}>Retire</Button>
    {/if}
    {#if actions.deleteNow}
      <Button size="sm" variant="ghost" class="text-destructive" onclick={actions.deleteNow.run}>
        {actions.deleteNow.label}
      </Button>
    {/if}
    {#if actions.replaceNow || actions.takeOut || actions.appCheck}
      <DropdownMenu.Root>
        <DropdownMenu.Trigger>
          {#snippet child({ props })}
            <Button
              {...props}
              size="icon"
              variant="ghost"
              class="size-8"
              aria-label="More for this address"
            >
              <Ellipsis aria-hidden="true" />
            </Button>
          {/snippet}
        </DropdownMenu.Trigger>
        <DropdownMenu.Content align="end" class="w-60">
          {#if actions.replaceNow}
            <DropdownMenu.Item disabled={busy} onSelect={actions.replaceNow}>
              Replace now, it is blocked
            </DropdownMenu.Item>
          {/if}
          {#if actions.appCheck}
            <DropdownMenu.Item onSelect={actions.appCheck}>Check with FCP's app</DropdownMenu.Item>
          {/if}
          {#if actions.takeOut}
            <DropdownMenu.Item disabled={busy} onSelect={actions.takeOut}>
              Take out of use, keep as a spare
            </DropdownMenu.Item>
          {/if}
        </DropdownMenu.Content>
      </DropdownMenu.Root>
    {/if}
  </div>
{/snippet}
