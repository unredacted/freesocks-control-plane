<script lang="ts">
  import { untrack } from 'svelte';
  import CircleCheck from '@lucide/svelte/icons/circle-check';
  import ChevronRight from '@lucide/svelte/icons/chevron-right';
  import { Button } from '@client/components/ui/button';
  import { providersQuery } from '@client/lib/edgesApi';
  import { adminConnectionModesQuery } from '@client/lib/queries';
  import { searchParam } from '@client/lib/urlState.svelte';
  import { cn } from '@client/lib/utils';
  import ProviderAccountDialog from '../../edges/forms/ProviderAccountDialog.svelte';
  import type { ZoneChoice } from '../../edges/forms/zones';
  import OriginDnsFields from '../components/OriginDnsFields.svelte';
  import { originAccountsOf } from '../lib/setupChange';
  import ServerNames from './ServerNames.svelte';
  import { MEMBER_CARDS, MORE_MODES, needsOriginDns, needsSniList } from './setupModel';
  import { setupModeName } from './setupNames';
  import { EMPTY_FOOTER, type StepFooter } from './stepFooter';
  import { SETUP_WORDS } from './setupWords';

  interface Props {
    modes: string[];
    listSlug: string | null;
    origin: { accountId: string; zoneId: string };
    configured: string[];
    setUp: boolean;
    onNext: () => void;
    footer?: StepFooter;
    head?: { heading: string; description: string };
  }
  let {
    modes = $bindable([]),
    listSlug = $bindable(null),
    origin = $bindable({ accountId: '', zoneId: '' }),
    configured,
    setUp,
    onNext,
    footer = $bindable(EMPTY_FOOTER),
    head = $bindable({ heading: '', description: '' }),
  }: Props = $props();
  const W = SETUP_WORDS.members;
  const catalog = adminConnectionModesQuery();
  const nameOf = (mode: string) => setupModeName(mode, catalog.data);
  const wantsList = $derived(needsSniList(modes));
  const wantsOrigin = $derived(needsOriginDns(modes));
  const part = searchParam('part');
  // Old links with a saved list open its checks. A return to the choices keeps the list.
  const stage = $derived(
    setUp
      ? 'configured'
      : part.value === 'dns' && wantsOrigin && (!wantsList || listSlug)
        ? 'dns'
        : wantsList && (part.value === 'names' || (!part.value && listSlug))
          ? 'names'
          : 'choose',
  );
  const choose = () => (part.value = 'choose');
  const names = () => (part.value = 'names');
  const dns = () => (part.value = 'dns');
  let more = $state(untrack(() => MORE_MODES.some((m) => modes.includes(m.mode))));

  const providers = providersQuery();
  const dnsAccounts = $derived(originAccountsOf(providers.data?.accounts ?? []));
  let accountOpen = $state(false);
  let zones = $state<ZoneChoice[]>([]);
  const account = $derived(dnsAccounts.find((a) => a.id === origin.accountId));
  const zone = $derived(zones.find((z) => z.id === origin.zoneId));
  $effect(() => {
    if (stage === 'dns' && !origin.accountId && dnsAccounts.length === 1)
      origin = { accountId: dnsAccounts[0]!.id, zoneId: '' };
  });

  $effect(() => {
    if (stage === 'names') return; // ServerNames supplies the heading and actions.
    if (stage === 'dns') {
      head = {
        heading: 'Choose a DNS zone',
        description:
          'FCP uses this zone for WebSocket node hostnames. Add the CDN address in step 5.',
      };
      footer = {
        ...EMPTY_FOOTER,
        back: { label: 'Back', run: wantsList ? names : choose },
        primary: {
          label: 'Review setup',
          run: onNext,
          disabled:
            !account?.enabled || !zone || (zone.status !== null && zone.status !== 'active'),
        },
      };
      return;
    }
    head = { heading: W.heading, description: setUp ? W.alreadySetUp : W.description };
    footer = {
      ...EMPTY_FOOTER,
      primary: setUp
        ? { label: 'Continue', run: onNext }
        : {
            label: wantsList ? 'Choose server names' : wantsOrigin ? 'Choose DNS zone' : 'Continue',
            run: wantsList ? names : dns,
            disabled: !modes.length,
          },
    };
  });
</script>

{#snippet card(mode: string, title: string, needs: string | null)}
  {@const on = modes.includes(mode)}
  <label
    class={cn(
      'grid cursor-pointer grid-cols-[minmax(0,1fr)_auto] items-center gap-3 p-3.5 has-focus-visible:ring-2 has-focus-visible:ring-inset has-focus-visible:ring-ring sm:p-4',
      on ? 'bg-primary/[0.09]' : 'hover:bg-accent/50',
    )}
    data-mode={mode}
  >
    <input
      type="checkbox"
      class="sr-only"
      checked={on}
      onchange={() => (modes = on ? modes.filter((m) => m !== mode) : [...modes, mode])}
    />
    <span class="space-y-0.5">
      <b class={cn('block text-[15px]', on && 'text-primary')}>{title}</b>
      <span class="text-muted-foreground block text-[13.5px]">{nameOf(mode)}</span>
      {#if needs}<span class="text-muted-foreground block text-[13px]">{needs}</span>{/if}
    </span>
    <span
      aria-hidden="true"
      class={cn(
        'text-primary text-[13px] font-semibold',
        on && 'bg-primary/10 rounded-md px-2 py-1 text-xs',
      )}
    >
      {on ? 'Selected' : 'Add'}
    </span>
  </label>
{/snippet}

{#if stage === 'configured'}
  <ul class="bg-popover divide-y rounded-xl border text-sm">
    {#each configured as id (id)}
      <li class="flex items-center gap-2 p-4">
        <CircleCheck class="text-success size-4" aria-hidden="true" />{nameOf(id)}
      </li>
    {/each}
  </ul>
{:else if stage === 'choose'}
  <div
    class="bg-popover divide-y overflow-hidden rounded-xl border"
    role="group"
    aria-label="Ways members connect"
  >
    {#each MEMBER_CARDS as c (c.id)}
      {@render card(c.mode, c.line, c.needs)}
    {/each}
    <button
      class="hover:bg-accent/50 flex w-full items-center justify-between p-3.5 text-start focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring sm:p-4"
      type="button"
      aria-expanded={more}
      onclick={() => (more = !more)}
    >
      <span>
        <b class="block text-[15px]">{W.more}</b><span class="text-muted-foreground text-[13.5px]">
          {W.moreHint}{!more && MORE_MODES.some((m) => modes.includes(m.mode)) ? ' · Selected' : ''}
        </span>
      </span>
      <ChevronRight class={cn('size-4', more && 'rotate-90')} aria-hidden="true" />
    </button>
    {#if more}
      {#each MORE_MODES as m (m.mode)}
        {@render card(m.mode, m.line, 'Needs a load balancer account. Fewer apps support XHTTP.')}
      {/each}
    {/if}
  </div>
  <div class="mt-4 space-y-1 text-sm" role="status">
    {#if modes.length}
      <h3 class="font-display text-[17px] font-bold">
        Next · {wantsList ? 'Check server names' : 'Choose a DNS zone'}
      </h3>
      {#if wantsList}
        <p>
          REALITY needs a cover site and one matching server name. You can reuse a list, paste names
          or look for them next.
        </p>
      {/if}
      {#if wantsOrigin}<p>
          Choose a DNS zone for WebSocket nodes{wantsList ? ' after checking names' : ''}. Add the
          CDN address in step 5.
        </p>{/if}
      <p class="text-muted-foreground pt-1 text-[13px]">Continuing here saves nothing.</p>
    {:else}
      <p>Choose at least one way to connect.</p>
    {/if}
  </div>
{:else if stage === 'names'}
  <ServerNames
    bind:listSlug
    bind:head
    bind:footer
    onBack={choose}
    onNext={wantsOrigin ? dns : onNext}
    nextLabel={wantsOrigin ? 'Choose DNS zone' : 'Review setup'}
  />
{:else}
  <section
    class="bg-popover space-y-3 rounded-xl border p-4"
    aria-label={W.origin.heading}
    data-slot="origin-dns"
  >
    {#if providers.isError && !providers.data}
      <p role="alert" class="text-destructive text-sm">Could not load DNS accounts.</p>
      <Button variant="outline" onclick={() => void providers.refetch()}>Reload accounts</Button>
    {:else if providers.isPending}
      <p role="status">Loading…</p>
    {:else if dnsAccounts.length === 0}
      <p>{W.origin.none}</p>
      <Button variant="outline" onclick={() => (accountOpen = true)}>{W.origin.add}</Button>
    {:else}
      <OriginDnsFields
        accounts={dnsAccounts}
        current={null}
        active
        required
        autoRefresh={false}
        bind:zones
        bind:accountId={origin.accountId}
        bind:zoneId={origin.zoneId}
      />
    {/if}
  </section>
  <ProviderAccountDialog bind:open={accountOpen} onCreated={() => (accountOpen = false)} />
{/if}
