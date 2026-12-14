<script lang="ts">
  import Link from '@client/components/Link.svelte';
  import { protocolLine } from '../lib/format';
  import { edgesPaths } from '../lib/routes';
  import { relativeTime } from '../lib/time';
  import { nodeTitle, type CountrySniRow } from './countrySniRows';
  import { sniHandedLine, sniPreferLine, sniScopeLine, sniVerdictLine } from './sniWords';
  import {
    checksLine,
    listsLine,
    namesOnListsLine,
    percent,
    realHostLine,
    reportsLine,
  } from './words';

  let { row, code, now }: { row: CountrySniRow; code: string; now: number } = $props();

  // Checks, marks and reports are facts about the name, shared by the nodes.
  const evidence = $derived([
    ...new Set(
      row.entries
        .flatMap(({ sni }) => [
          sni.markAt ? `Marked ${relativeTime(sni.markAt, now)}.` : null,
          checksLine(sni, now),
          realHostLine(sni, now),
          listsLine(sni),
          reportsLine(sni),
        ])
        .filter(Boolean),
    ),
  ]);
</script>

<div class="bg-accent/20 space-y-1 px-4 py-3 text-[13px] sm:px-[18px]">
  {#if row.source.family}
    <Link
      href={edgesPaths.family(row.source.family)}
      class="text-primary inline-flex min-h-9 items-center font-medium hover:underline"
    >
      Open list · {row.source.familyLabel ?? row.source.family} →
    </Link>
  {/if}
  <p>{sniVerdictLine(row.source)} {row.summary ? sniScopeLine(row.summary, code) : ''}</p>
  {#if row.summary}
    {#if row.summary.preferred}
      <p class:text-warning={!!row.summary.preferDoubt}>{sniPreferLine(row.summary)}</p>
    {/if}
    {#if sniHandedLine(row.summary)}<p>{sniHandedLine(row.summary)}</p>{/if}
  {/if}
  {#each evidence as line (line)}
    <p class="text-muted-foreground">{line}</p>
  {/each}
  {#if row.entries.length}
    <ul class="mt-2 divide-y border-t" aria-label={`Transports for ${row.name}`}>
      {#each row.entries as { node, transport, sni } (`${node.relayId}|${transport.listenerId}`)}
        <li class="flex flex-wrap items-center gap-x-3 py-1">
          <Link
            class="text-primary inline-flex min-h-9 items-center hover:underline"
            href={edgesPaths.node(node.slug)}
          >
            {nodeTitle(node)}
          </Link>
          <span class="text-muted-foreground">{protocolLine(transport)} · {transport.key}</span>
          {#if namesOnListsLine(transport)}
            <span class="text-muted-foreground">{namesOnListsLine(transport)}</span>
          {/if}
          {#if !transport.usable}<span>Inactive transport</span>{/if}
          {#if sni.status === 'retired'}
            <span>Draining</span>
          {:else if !sni.offered}
            <span>Not offered here</span>
          {/if}
          {#if sni.qualified === false}
            <span class="text-warning">Cover site no longer serves this SNI</span>
          {/if}
          {#if sni.handed > 0}
            <span class="tabular-nums sm:ms-auto">{percent(sni.handed)} of sample</span>
          {/if}
          {#if sni.state !== row.source.state || sni.basis !== row.source.basis}
            <span class="text-muted-foreground basis-full">
              {sniVerdictLine(sni)}
            </span>
          {/if}
        </li>
      {/each}
    </ul>
  {/if}
  {#if row.source.handed > 0 || row.entries.some(({ sni }) => sni.handed > 0)}
    <p class="text-muted-foreground text-xs">
      Shares estimate primary address usage for sampled Freedom keys in {code}.
      {#if row.summary && row.summary.transports > 1}The summary shows the highest transport share.{/if}
    </p>
  {/if}
</div>
