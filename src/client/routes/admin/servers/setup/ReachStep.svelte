<script lang="ts">
  /**
   * Set up FCP, step 5 (optional): Reach censored countries. Two rows, each
   * opening the dialog Overview and Nodes use: Add a provider account
   * (../../edges/forms/ProviderAccountDialog.svelte), then Front a node
   * (../../edges/simple/FrontNodeDialog.svelte, its run kept in `?run=`).
   * "Later" skips to Done; the Overview's Getting started keeps both.
   *
   * Props:
   *   backendSlug: string | null    preset for Front a node
   *   onNext: () => void
   *   footer, head                  (bindable, out)
   */
  import { useQueryClient } from '@tanstack/svelte-query';
  import Check from '@lucide/svelte/icons/check';
  import { Button } from '@client/components/ui/button';
  import { attentionQuery, invalidateOverview, providersQuery } from '@client/lib/edgesApi';
  import { searchParam, setSearchParams } from '@client/lib/urlState.svelte';
  import { cn } from '@client/lib/utils';
  import ProviderAccountDialog from '../../edges/forms/ProviderAccountDialog.svelte';
  import FrontNodeDialog from '../../edges/simple/FrontNodeDialog.svelte';
  import { frontedCount } from '../overview/overviewModel';
  import { EMPTY_FOOTER, type StepFooter } from './stepFooter';
  import { SETUP_WORDS } from './setupWords';

  interface Props {
    backendSlug: string | null;
    onNext: () => void;
    footer?: StepFooter;
    head?: { heading: string; description: string };
  }
  let {
    backendSlug,
    onNext,
    footer = $bindable(EMPTY_FOOTER),
    head = $bindable({ heading: '', description: '' }),
  }: Props = $props();
  const W = SETUP_WORDS.reach;
  const qc = useQueryClient();
  const providers = providersQuery();
  const attention = attentionQuery();
  const accounts = $derived(providers.data?.accounts.length ?? 0);
  const fronted = $derived(attention.data ? frontedCount(attention.data.origins ?? []) : 0);

  let accountOpen = $state(false);
  // Front a node and its run live in the URL, like on Nodes (`?front=1`, `?run=`).
  const frontParam = searchParam('front');
  const runParam = searchParam('run');
  const frontOpen = $derived(frontParam.value === '1' || runParam.value !== '');
  const openFront = (): void => setSearchParams({ front: '1', run: null });
  const closeFront = (): void => {
    setSearchParams({ front: null, run: null });
    invalidateOverview(qc);
  };

  const openAccount = (): void => {
    accountOpen = true;
  };
  const rows = $derived<
    { id: string; title: string; line: string; action: string; done: boolean; run: () => void }[]
  >([
    { id: 'account', ...W.account, done: accounts > 0, run: openAccount },
    { id: 'front', ...W.front, done: fronted > 0, run: openFront },
  ]);
  const next = $derived(rows.find((r) => !r.done) ?? null);

  $effect(() => {
    head = { heading: W.heading, description: W.description };
    footer = {
      ...EMPTY_FOOTER,
      back: next ? { label: W.later, run: onNext } : null,
      primary: next ? { label: next.action, run: next.run } : { label: 'Continue', run: onNext },
    };
  });
</script>

<ol class="m-0 list-none rounded-lg border p-0" data-slot="reach">
  {#each rows as r, i (r.id)}
    {@const current = next?.id === r.id}
    <li
      class={cn(
        'grid grid-cols-[28px_minmax(0,1fr)] items-start gap-3 px-3.5 py-3 sm:grid-cols-[28px_minmax(0,1fr)_auto] sm:items-center',
        i > 0 && 'border-t',
        current && 'bg-accent/40',
      )}
      aria-current={current ? 'step' : undefined}
    >
      <span
        class={cn(
          'grid size-7 place-items-center rounded-full text-xs font-bold',
          r.done && 'bg-primary text-primary-foreground',
          current && 'border-primary text-primary border-2',
          !r.done && !current && 'text-muted-foreground border',
        )}
        aria-hidden="true"
      >
        {#if r.done}<Check class="size-3.5" />{:else}{i + 1}{/if}
      </span>
      <div class="min-w-0">
        <p class={cn('m-0 text-sm font-semibold', r.done && 'text-muted-foreground font-medium')}>
          {r.title}
          {#if r.done}<span class="sr-only">(done)</span>{/if}
        </p>
        {#if !r.done}<p class="text-muted-foreground m-0 text-[12.5px]">{r.line}</p>{/if}
      </div>
      {#if !r.done && !current}
        <div class="col-start-2 sm:col-start-auto">
          <Button size="sm" variant="outline" onclick={r.run}>{r.action}</Button>
        </div>
      {/if}
    </li>
  {/each}
</ol>

<ProviderAccountDialog bind:open={accountOpen} onCreated={() => (accountOpen = false)} />
{#if frontOpen}
  <FrontNodeDialog
    open={frontOpen}
    runId={runParam.value || null}
    server={backendSlug}
    onRunCreated={(id) => setSearchParams({ run: id, front: null })}
    onClose={closeFront}
  />
{/if}
