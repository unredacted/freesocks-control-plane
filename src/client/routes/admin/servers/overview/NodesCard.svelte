<script lang="ts">
  import ChevronRight from '@lucide/svelte/icons/chevron-right';
  import Link from '@client/components/Link.svelte';
  import { Button } from '@client/components/ui/button';
  import CheckBars from '../ui/CheckBars.svelte';
  import CountBadge from '../ui/CountBadge.svelte';
  import Flag from '../ui/Flag.svelte';
  import StatusPill from '../ui/StatusPill.svelte';
  import { serversPaths } from '../lib/routes';
  import TriangleAlert from '@lucide/svelte/icons/triangle-alert';
  import { commonNodeHint, type NodeLine } from './fleetModel';

  interface Props {
    lines: readonly NodeLine[];
    historyOpen: boolean;
    max: number;
    onFront?: () => void;
  }
  let { lines, historyOpen, max, onFront }: Props = $props();
  const shown = $derived(lines.slice(0, max));
  const shared = $derived(commonNodeHint(lines));
  const uid = $props.id();
</script>

<section aria-labelledby={uid} class="bg-popover min-w-0 overflow-hidden rounded-2xl border">
  <div class="flex flex-wrap items-center justify-between gap-x-3 px-4 py-3 sm:px-5">
    <h2 id={uid} class="flex items-center gap-2 text-base font-semibold">
      Nodes <CountBadge count={lines.length} />
    </h2>
    <div class="flex flex-wrap items-center gap-3">
      {#if onFront}<Button variant="ghost" size="sm" onclick={onFront}>Front a node</Button>{/if}
      <Link
        href={serversPaths.nodes()}
        class="text-primary inline-flex items-center gap-1 text-sm font-medium underline-offset-4 hover:underline"
      >
        View all<span class="sr-only"> nodes</span><ChevronRight
          class="size-3.5"
          aria-hidden="true"
        />
      </Link>
    </div>
  </div>
  {#if shared}
    <p class="bg-warning-soft flex items-start gap-2.5 border-t px-4 py-2.5 text-[13px] sm:px-5">
      <TriangleAlert class="text-warning mt-0.5 size-4 shrink-0" aria-hidden="true" />
      {shared}
    </p>
  {/if}
  <ul aria-label="Nodes" class="divide-y border-t">
    {#each shown as node, index (node.key)}
      {@const hint = !shared && node.hint}
      <li class="hover:bg-accent/50 relative px-4 py-3 sm:px-5">
        <div class="flex items-center gap-2.5">
          {#if node.countryCode}<Flag code={node.countryCode} size="md" decorative />{/if}
          <div class="min-w-0 flex-1">
            <div class="flex flex-wrap items-baseline justify-between gap-x-2">
              <span class="min-w-0">
                {#if node.href}
                  <Link
                    href={node.href}
                    aria-describedby={uid + '-' + index}
                    class="focus-visible:ring-ring inline rounded-sm text-sm font-semibold wrap-anywhere outline-none after:absolute after:inset-0 focus-visible:ring-2"
                  >
                    {node.name}
                  </Link>
                {:else}<b class="text-sm wrap-anywhere">{node.name}</b>{/if}
              </span>
              {#if (hint || shared) && node.online !== null}
                <span class="text-muted-foreground text-xs tabular-nums">
                  {node.online.toLocaleString('en')} online
                </span>
              {/if}
            </div>
            <div
              id={uid + '-' + index}
              class="text-muted-foreground mt-0.5 text-xs wrap-anywhere"
              title={node.sentence || undefined}
            >
              {#if hint}
                <span class="sr-only">{node.place ?? ''} {node.pill.label}</span>
                <span
                  class="font-medium {node.dot === 'red'
                    ? 'text-destructive'
                    : node.dot === 'amber'
                      ? 'text-warning'
                      : 'text-foreground'}"
                >
                  {hint.label}
                </span>{#if hint.next}{' · '}{hint.next}{/if}
              {:else}
                <span class="sr-only">
                  {node.place ?? ''}
                  {shared ? node.hint?.label : node.pill.label}
                </span>
                {#if shared && node.backend}Backend {node.backend}{' · '}{/if}{node.waysIn.label}
                {#if !shared && node.online !== null}
                  · {node.online.toLocaleString('en')} online{/if}
                {#if !shared && node.load !== null}
                  · {Math.round(node.load * 100)}% load{/if}
              {/if}
            </div>
          </div>
          {#if !hint && !shared}<StatusPill kind={node.pill.kind} label={node.pill.label} />{/if}
          {#if node.href}<ChevronRight
              class="text-muted-foreground size-4 shrink-0"
              aria-hidden="true"
            />{/if}
        </div>
        {#if historyOpen && node.bars?.some((mark) => mark !== 'none')}
          <CheckBars
            states={node.bars}
            height={14}
            class="mt-2"
            label={node.name + ', last 24 hours'}
          />
        {/if}
      </li>
    {/each}
  </ul>
</section>
