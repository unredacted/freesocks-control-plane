<script lang="ts" module>
  import type { EdgeAdmin } from '@shared/contracts/edges';
  import type { SeenRow, WayState } from '../lib/waysWords';

  /** The open way in, as the panel shows it. */
  export type PanelWay =
    | {
        kind: 'address';
        edge: EdgeAdmin;
        state: WayState;
        /** "Published for 6 d", "Deleted in 3 h". */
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
  import ChevronDown from '@lucide/svelte/icons/chevron-down';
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
  import { WAYS_WORDS, type WayTone } from '../lib/waysWords';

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
  label={way.kind === 'direct' ? WAYS_WORDS.direct : undefined}
  level={3}
  class={cn('min-w-0 [overflow-wrap:anywhere]', way.kind === 'address' && 'rounded-none border-0')}
  foot={way.kind === 'address' && way.spareReady ? spareFoot : undefined}
>
  {#snippet right()}
    {#if actions.check}
      <Button size="sm" variant="outline" disabled={actions.checking} onclick={actions.check}>
        {actions.checking ? 'Checking…' : 'Check now'}
      </Button>
    {/if}
  {/snippet}

  {#if way.kind === 'address' && forms}
    {@render buttons()}
    {#each forms.others as other (other)}
      <KvRow label="Also" keyWidth={KEY}>
        <span class="break-all font-mono text-[13px]">{other}</span>
      </KvRow>
    {/each}
    {#if way.provider}<KvRow label="Provider" keyWidth={KEY}>{way.provider}</KvRow>{/if}
    {#if way.state === 'retiring'}
      <KvRow label="Ends" keyWidth={KEY}>{way.stateLine}</KvRow>
      <KvRow label="Delivery" keyWidth={KEY}>
        Excluded from new configurations. Existing clients may still use it.
      </KvRow>
    {:else if way.state === 'spare'}
      <KvRow label="Delivery" keyWidth={KEY}>Excluded from new configurations.</KvRow>
    {/if}
    {#if way.serves}<KvRow label="Serves" keyWidth={KEY}>{way.serves}</KvRow>{/if}
    {#if way.only}<KvRow label="Audience" keyWidth={KEY}>{way.only}</KvRow>{/if}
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
          <CopyButton value={way.address} label="Copy address" class="size-11 sm:size-8" />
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
        class="m-0 grid list-none gap-x-4 gap-y-1.5 p-0 md:grid-cols-2 xl:grid-cols-4"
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
    {#if forms}<CopyButton value={forms.main} label="Copy address" class="size-11 sm:size-8" />{/if}
    {#if actions.putInUse}
      <Button size="sm" variant="outline" disabled={busy} onclick={actions.putInUse}>
        Review spare
      </Button>
    {/if}
    {#if actions.test}
      <Button size="sm" variant="outline" onclick={actions.test}>Test it</Button>
    {/if}
    {#if actions.keep}
      <Button size="sm" variant="outline" onclick={actions.keep}>Keep as a spare</Button>
    {/if}
    {#if actions.check}
      <Button size="sm" variant="outline" disabled={actions.checking} onclick={actions.check}>
        {actions.checking ? 'Checking…' : 'Check now'}
      </Button>
    {/if}
    {#if actions.replace || actions.replaceNow || actions.retire || actions.deleteNow || actions.takeOut || actions.appCheck}
      <DropdownMenu.Root>
        <DropdownMenu.Trigger>
          {#snippet child({ props })}
            <Button {...props} size="sm" variant="outline">
              Address actions <ChevronDown aria-hidden="true" />
            </Button>
          {/snippet}
        </DropdownMenu.Trigger>
        <DropdownMenu.Content align="end" class="w-60">
          {#if actions.replace}
            <DropdownMenu.Item disabled={busy} onSelect={actions.replace}>
              Replace
            </DropdownMenu.Item>
          {/if}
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
          {#if actions.retire}
            <DropdownMenu.Item variant="destructive" disabled={busy} onSelect={actions.retire}>
              Retire
            </DropdownMenu.Item>
          {/if}
          {#if actions.deleteNow}
            <DropdownMenu.Item variant="destructive" onSelect={actions.deleteNow.run}>
              {actions.deleteNow.label}
            </DropdownMenu.Item>
          {/if}
        </DropdownMenu.Content>
      </DropdownMenu.Root>
    {/if}
  </div>
{/snippet}
