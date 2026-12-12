<script lang="ts">
  /**
   * The hostname pool of an account whose provider cannot be told a new
   * hostname (Google Project Shield): the names the operator added at the
   * provider by hand. Each new front takes the next free one, once. Shows
   * every name with its state, lets a taken name be offered again, and edits
   * the list (one PATCH of the account's settings; the server keeps a name a
   * live front has as taken whatever the list says).
   *
   * Props:
   *   account: EdgeProviderAccountAdmin      one whose `hostnamePool` is not null
   */
  import { untrack } from 'svelte';
  import { createMutation, useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import ListPlus from '@lucide/svelte/icons/list-plus';
  import { Button } from '@client/components/ui/button';
  import { Label } from '@client/components/ui/label';
  import type { EdgeProviderAccountAdmin } from '../../../../../shared/contracts/edges';
  import { invalidateProviders, updateProvider } from '../../../../lib/edgesApi';
  import Card from '../../servers/ui/Card.svelte';
  import KvRow from '../../servers/ui/KvRow.svelte';
  import StatusPill from '../../servers/ui/StatusPill.svelte';
  import { edgeErrorMessage } from '../lib/edgeErrors';
  import {
    POOL_STATE_WORDS,
    parsePoolText,
    poolSummary,
    poolTextOf,
    poolTextProblem,
  } from './hostnamePoolWords';

  interface Props {
    account: EdgeProviderAccountAdmin;
  }
  let { account: a }: Props = $props();

  const qc = useQueryClient();
  const uid = $props.id();
  const pool = $derived(a.hostnamePool ?? []);

  let editing = $state(false);
  let text = $state(untrack(() => poolTextOf(a.hostnamePool ?? [])));
  const problem = $derived(poolTextProblem(text));
  const changed = $derived(parsePoolText(text).join('\n') !== poolTextOf(pool));

  function startEdit() {
    text = poolTextOf(pool);
    editing = true;
  }

  const save = createMutation(() => ({
    mutationFn: () =>
      updateProvider(a.id, { settings: { ...a.settings, hostnames: parsePoolText(text) } }),
    onSuccess: () => {
      invalidateProviders(qc);
      toast.success('Hostname list saved');
      editing = false;
    },
    onError: (err: unknown) => toast.error(edgeErrorMessage(err)),
  }));

  const release = createMutation(() => ({
    mutationFn: (hostname: string) => updateProvider(a.id, { releaseHostnames: [hostname] }),
    onSuccess: () => {
      invalidateProviders(qc);
      toast.success('Offered again');
    },
    onError: (err: unknown) => toast.error(edgeErrorMessage(err)),
  }));
</script>

<Card label="Hostnames on the site" icon={ListPlus}>
  {#snippet right()}
    <span class="text-muted-foreground text-[12.5px]">{poolSummary(pool)}</span>
  {/snippet}
  {#if pool.length === 0}
    <KvRow label="None yet" keyWidth="160px">
      Add a hostname to the site in the provider's dashboard, then list it here.
    </KvRow>
  {/if}
  {#if pool.length && !pool.some((p) => p.state === 'free')}
    <p class="bg-warning-soft m-0 px-4 py-3 text-sm">
      No free hostnames. Add a name at the provider, verify ownership, then edit this list. Existing
      addresses keep their names.
    </p>
  {/if}
  {#each pool as p (p.hostname)}
    {@const w = POOL_STATE_WORDS[p.state]}
    <div class="flex flex-wrap items-center justify-between gap-2 border-t px-4 py-2.5 text-sm">
      <span class="font-mono [overflow-wrap:anywhere]">{p.hostname}</span>
      <span class="flex items-center gap-2 font-sans">
        {#if p.state === 'taken'}
          <Button
            size="sm"
            variant="ghost"
            disabled={release.isPending}
            onclick={() => release.mutate(p.hostname)}
          >
            Offer again
          </Button>
        {/if}
        <StatusPill kind={w.kind} label={w.label} title={w.hint} />
      </span>
      {#if p.state === 'other_zone'}<span class="text-muted-foreground w-full text-xs">
          {w.hint}
        </span>{/if}
    </div>
  {/each}
  {#if editing}
    <div class="border-border/70 space-y-2 border-t px-4 py-3 sm:px-[18px]">
      <Label for={`${uid}-pool`}>One hostname a line</Label>
      <textarea
        id={`${uid}-pool`}
        class="border-input placeholder:text-muted-foreground focus-visible:ring-ring flex min-h-32 w-full rounded-md border bg-transparent px-3 py-2 font-mono text-sm shadow-xs focus-visible:ring-2 focus-visible:outline-none disabled:cursor-not-allowed disabled:opacity-50"
        placeholder="one.example.org"
        value={text}
        disabled={save.isPending}
        oninput={(e) => (text = e.currentTarget.value)}></textarea>
      {#if problem}
        <p class="text-destructive text-sm" role="alert">{problem}</p>
      {/if}
      <p class="text-muted-foreground text-xs">
        List a name only after you added it to the site and made the ownership record the dashboard
        shows. Names go directly under the zone, like name.example.org. A front that has a name
        keeps it if you remove the name here.
      </p>
      <span class="flex flex-wrap gap-2">
        <Button
          size="sm"
          disabled={!changed || problem !== null || save.isPending}
          onclick={() => save.mutate()}
        >
          {save.isPending ? 'Saving' : 'Save list'}
        </Button>
        <Button
          size="sm"
          variant="ghost"
          disabled={save.isPending}
          onclick={() => (editing = false)}
        >
          Cancel
        </Button>
      </span>
    </div>
  {/if}
  {#snippet foot()}
    <span class="flex flex-wrap items-center justify-between gap-2">
      <span>
        Each new front takes the next free name, once. FCP writes its address records and removes
        them with the front.
      </span>
      {#if !editing}
        <Button size="sm" variant="outline" onclick={startEdit}>Edit list</Button>
      {/if}
    </span>
  {/snippet}
</Card>
