<script lang="ts">
  /**
   * SNIs -> Ports (`/admin/servers/snis/ports`): every SNI list with the ports
   * that use it. A list's line says what its ports show anyone without a
   * member's key (one cover site, or each SNI's own site), its counts and its
   * network; under it each port with its status and ONE next step
   * (FamilyPort, the node page's TransportNames for every node at once).
   * "Add an SNI list" opens the one dialog every entry point shares.
   */
  import { Button } from '@client/components/ui/button';
  import { Skeleton } from '@client/components/ui/skeleton';
  import Link from '@client/components/Link.svelte';
  import { ApiCallError } from '@client/lib/api';
  import { familiesQuery } from '@client/lib/sniApi';
  import { familyDetailsQueries } from '@client/lib/sniPageApi';
  import { edgesPaths } from '../lib/routes';
  import StatusDot from '../simple/StatusDot.svelte';
  import AddSniListDialog from './AddSniListDialog.svelte';
  import FamilyPort from './FamilyPort.svelte';
  import SnisHeader from './SnisHeader.svelte';
  import { listDot, listLine } from './lib/listWords';
  import { coverKindWords } from './lib/sniPageWords';
  import { sniErrorWords } from './lib/words';

  const codeOf = (e: unknown) => (e instanceof ApiCallError ? e.payload.error.code : null);
  const families = familiesQuery();
  const details = familyDetailsQueries(() => families.data?.families ?? []);
  const bindingsOf = (slug: string) =>
    details.details.find((d) => d.family.slug === slug)?.bindings ?? null;
  let addOpen = $state(false);
</script>

<SnisHeader current="ports" />

<div class="mb-4 flex justify-end">
  <Button variant="outline" size="sm" onclick={() => (addOpen = true)}>Add an SNI list</Button>
</div>

{#if families.isPending}
  <Skeleton class="h-32 w-full" />
{:else if families.isError}
  <p class="text-destructive text-sm">{sniErrorWords(codeOf(families.error))}</p>
{:else if (families.data?.families.length ?? 0) === 0}
  <p class="text-muted-foreground text-sm">
    No SNI list yet. Add one here, or open a node under Nodes and choose "Add an SNI list" on its
    REALITY transport.
  </p>
{:else}
  <ul class="space-y-6" aria-label="SNI lists">
    {#each families.data?.families ?? [] as f (f.id)}
      {@const bindings = bindingsOf(f.slug)}
      <li class="space-y-2">
        <div class="flex flex-wrap items-center gap-x-3 gap-y-1">
          <StatusDot dot={listDot(f)} />
          <Link
            href={edgesPaths.family(f.slug)}
            class="font-medium underline-offset-4 hover:underline"
          >
            {f.label}
          </Link>
          <span class="text-muted-foreground text-xs">
            {coverKindWords(f.target.kind)} ·
            <span class="font-mono">{f.target.address}:{f.target.port}</span>{f.network
              ? ` · ${f.network.label}`
              : ''}
          </span>
        </div>
        <p class="text-muted-foreground text-sm">{listLine(f)}</p>
        {#if bindings === null && f.slug in details.errorOf}
          <p class="text-destructive text-sm">
            This list could not be read: {sniErrorWords(codeOf(details.errorOf[f.slug]))}
          </p>
        {:else if bindings === null}
          <Skeleton class="h-16 w-full" />
        {:else if bindings.length === 0}
          <p class="text-muted-foreground text-sm">
            No port uses it yet. Open a node under Nodes and choose "Add an SNI list" on its REALITY
            transport, or pick a port on the list's page.
          </p>
        {:else}
          {#each bindings as b (b.id)}
            <FamilyPort binding={b} />
          {/each}
        {/if}
      </li>
    {/each}
  </ul>
{/if}

<AddSniListDialog bind:open={addOpen} />
