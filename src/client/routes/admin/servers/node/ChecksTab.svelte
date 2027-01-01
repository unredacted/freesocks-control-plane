<script lang="ts">
  /**
   * The node page's Checks tab: every check of the node in one matrix
   * (lib/waysWords.ts `checkMatrix`). A row per transport, worst first; a
   * column for FCP's own app check and one per checked country; each cell the
   * newest verdict over its last 24 hours as bars (an hour a bar). A row opens
   * in place: the app check's bars, each country that is not reachable with
   * the networks that failed, what to do (one button), and each address's
   * bars. A line with nothing behind it is left out, never drawn empty.
   *
   * On a phone each transport is a block of its cells, one per line.
   *
   * Props:
   *   rows: MatrixRow[]               worst first
   *   countries: string[]             the country columns
   *   checking: boolean               a Check now is out
   *   onCheck?: () => void            Check now (absent: not offered)
   *   onTodo: (row) => void           the row's What to do button
   *   onAddress?: (edgeId) => void    open an address under Ways in
   *   note: string                    how often the checks run
   *   empty: string                   said when nothing was checked yet
   */
  import ChevronDown from '@lucide/svelte/icons/chevron-down';
  import { Button } from '@client/components/ui/button';
  import { countryName } from '@client/lib/countries';
  import { cn } from '@client/lib/utils';
  import type { NodeIntentView } from '@shared/contracts/servers';
  import { checkAge, agoWords } from '../lib/nodeOverview';
  import Card from '../ui/Card.svelte';
  import CheckBars from '../ui/CheckBars.svelte';
  import Flag from '../ui/Flag.svelte';
  import type { UiTone } from '../ui/parts';
  import {
    CHECKS_WORDS,
    hourly,
    matrixRank,
    saysFailed,
    type CheckCell,
    type MatrixRow,
  } from '../lib/waysWords';

  interface Props {
    backend?: { label: string; lastRead: string; stale: boolean };
    from?: string;
    appCheck?: NodeIntentView['appCheck'];
    newestCountry?: string | null;
    rows: readonly MatrixRow[];
    countries: readonly string[];
    checking?: boolean;
    onCheck?: () => void;
    onTodo: (row: MatrixRow) => void;
    onAddress?: (edgeId: string) => void;
    note: string;
    empty: string;
  }
  let {
    backend,
    from,
    appCheck,
    newestCountry,
    rows,
    countries,
    checking = false,
    onCheck,
    onTodo,
    onAddress,
    note,
    empty,
  }: Props = $props();

  // The worst row opens by itself when it has a problem; a click takes over from there.
  let picked = $state<string | null | undefined>(undefined);
  const open = $derived(
    picked !== undefined ? picked : rows[0] && matrixRank(rows[0]) >= 2 ? rows[0].tag : null,
  );
  const toggle = (tag: string) => (picked = open === tag ? null : tag);
  const uid = $props.id();

  const TEXT: Record<UiTone, string> = {
    ok: 'text-foreground',
    warn: 'text-warning',
    bad: 'text-destructive',
    info: 'text-info',
    muted: 'text-muted-foreground',
  };
  const DOT: Record<UiTone, string> = {
    ok: 'bg-success',
    warn: 'bg-warning',
    bad: 'bg-destructive',
    info: 'bg-info',
    muted: 'bg-muted-status',
  };
  const ran = (c: CheckCell | undefined) => !!c && c.bars.some((b) => b !== 'none');
  // No app check on any row (a node added by hand has none): its column is left out.
  const showApp = $derived(rows.some((r) => !!r.app.verdict || ran(r.app)));
  // Allow 120px per result (including the bars), plus transport and toggle.
  const fitsTable = $derived(countries.length + Number(showApp) <= 4);
  // Nothing checked: no verdict anywhere (a node added by hand has verdicts and no bars).
  const nothing = $derived(
    rows.every((r) => !r.app.verdict && Object.values(r.countries).every((c) => !c.verdict)),
  );
</script>

{#snippet cell(c: CheckCell | undefined, label: string)}
  {#if c?.verdict}
    <span
      class={cn(
        'inline-flex items-center gap-1.5 text-[12.5px] font-medium whitespace-nowrap',
        TEXT[c.verdict.tone],
      )}
    >
      <span class={cn('size-2 rounded-full', DOT[c.verdict.tone])} aria-hidden="true"></span>
      {c.verdict.word}
    </span>
  {:else}
    <span
      class="text-muted-foreground inline-flex items-center gap-1.5 text-[12.5px] whitespace-nowrap"
    >
      <span class="bg-muted-status size-2 rounded-full" aria-hidden="true"></span>not checked
    </span>
  {/if}
  {#if ran(c)}
    {@const age = checkAge(from, c!.bars, Date.now())}
    {#if age}<span class="text-muted-foreground block text-xs">{age}</span>{/if}
    <CheckBars states={hourly(c!.bars)} count={24} height={12} class="mt-1 w-24" {label} />
  {/if}
{/snippet}

{#snippet details(r: MatrixRow)}
  {@const problems = countries.filter((cc) => {
    const t = r.countries[cc]?.verdict?.tone;
    return t === 'bad' || t === 'warn';
  })}
  <div
    class="grid min-w-0 grid-cols-1 gap-3 p-3 [overflow-wrap:anywhere] @min-[560px]:grid-cols-2 sm:px-[18px] @min-[850px]:grid-cols-3"
  >
    <div class="rounded-lg border bg-card p-3 [overflow-wrap:anywhere]">
      <div class="text-muted-foreground text-xs font-medium">{CHECKS_WORDS.todo}</div>
      {#if backend && !r.todo.action && matrixRank(r) === 1}
        <p class="m-0 mt-1 text-sm">
          The recorded checks passed. Group assignment and delivery are separate.
        </p>
      {:else}
        {#if r.todo.title !== r.todo.label}<div class="mt-0.5 text-sm font-semibold">
            {r.todo.title}
          </div>{/if}
        <p class="text-muted-foreground mt-1 mb-2 text-[12.5px]">{r.todo.body}</p>
        {#if r.todo.action && r.todo.label}
          <Button
            class="h-auto min-h-9 max-w-full whitespace-normal max-sm:min-h-11"
            size="sm"
            onclick={() => onTodo(r)}
          >
            {r.todo.label}
          </Button>
        {/if}
      {/if}
    </div>
    {#if r.app.verdict}
      <div class="bg-background/60 rounded-lg border p-3">
        <div class="text-muted-foreground text-xs font-medium">
          {CHECKS_WORDS.appDetail(r.name)}
        </div>
        <div class={cn('mt-0.5 text-sm font-semibold', r.app.verdict && TEXT[r.app.verdict.tone])}>
          {r.app.verdict?.word ?? 'not checked'}
        </div>
        {#if ran(r.app)}
          <CheckBars
            states={r.app.bars}
            height={34}
            axis
            class="mt-2"
            label={CHECKS_WORDS.appDetail(r.name)}
          />
        {/if}
      </div>
    {/if}
    {#each problems as cc (cc)}
      {@const c = r.countries[cc]!}
      <div class="bg-background/60 rounded-lg border p-3" data-testid="check-country-detail">
        <div class="text-muted-foreground flex items-center gap-1.5 text-xs font-medium">
          <Flag code={cc} decorative />{CHECKS_WORDS.from(countryName(cc, 'en'))}
        </div>
        <div
          class={cn(
            'mt-0.5 text-sm font-semibold first-letter:uppercase',
            c.verdict && TEXT[c.verdict.tone],
          )}
        >
          {c.verdict?.word}
        </div>
        {#if saysFailed(r.networks[cc])}
          <div class="text-muted-foreground text-xs">{r.networks[cc]}</div>
        {/if}
        {#if ran(c)}
          <CheckBars
            states={c.bars}
            height={22}
            axis
            class="mt-2"
            label={`${r.name}, ${countryName(cc, 'en')}`}
          />
        {/if}
      </div>
    {/each}
    {#if r.addresses.length > 0}
      <div class="bg-background/60 rounded-lg border p-3 col-span-full">
        <div class="text-muted-foreground mb-2 text-xs font-medium">{CHECKS_WORDS.addresses}</div>
        <ul class="m-0 grid list-none gap-2 p-0">
          {#each r.addresses as a (a.key)}
            <li
              class="grid items-center gap-x-4 gap-y-1 grid-cols-[repeat(auto-fit,minmax(min(100%,110px),1fr))] [&>:first-child]:col-span-full [&>span]:flex [&>span]:flex-wrap [&>span]:gap-x-1"
            >
              {#if a.edgeId && onAddress}
                <button
                  type="button"
                  class="text-start max-sm:min-h-11 font-mono text-[12.5px] hover:underline"
                  onclick={() => onAddress(a.edgeId!)}
                >
                  {a.label}
                </button>
              {:else}
                <span class="font-mono text-[12.5px]">{a.label}</span>
              {/if}
              {#if a.app.verdict}
                <span>
                  <span class="text-muted-foreground text-[11px]">{CHECKS_WORDS.app}</span>
                  {@render cell(a.app, `${a.label}, ${CHECKS_WORDS.app}`)}
                </span>
              {/if}
              {#each countries as cc (cc)}
                {#if a.countries[cc]?.verdict}
                  <span>
                    <span class="text-muted-foreground inline-flex items-center gap-1 text-[11px]">
                      <Flag code={cc} decorative />{cc}
                    </span>
                    {@render cell(a.countries[cc], `${a.label}, ${countryName(cc, 'en')}`)}
                  </span>
                {/if}
              {/each}
            </li>
          {/each}
        </ul>
      </div>
    {/if}
  </div>
{/snippet}

<div class="@container flex min-w-0 flex-col gap-4" data-testid="node-checks">
  {#if backend}
    <dl
      class="bg-card m-0 grid divide-y rounded-xl border text-sm @min-[660px]:grid-cols-3 @min-[660px]:divide-x @min-[660px]:divide-y-0"
    >
      <div class="px-4 py-3">
        <dt class="font-semibold">Backend connection</dt>
        <dd class="m-0" class:text-warning={backend.stale}>{backend.label} · {backend.lastRead}</dd>
      </div>
      <div class="px-4 py-3">
        <dt class="font-semibold">App check</dt>
        <dd class="m-0 first-letter:uppercase">
          {appCheck
            ? appCheck.state + ' · ' + agoWords(appCheck.at, Date.now())
            : showApp
              ? 'See each transport below'
              : 'No result in 24 hours'}
        </dd>
      </div>
      <div class="px-4 py-3">
        <dt class="font-semibold">Country checks</dt>
        <dd class="m-0">Measure network reachability only</dd>
      </div>
    </dl>
  {:else if newestCountry}
    <p class="text-muted-foreground text-sm">
      Newest country check · {agoWords(newestCountry, Date.now())}
    </p>
  {/if}
  <Card
    class="bg-popover"
    label={nothing ? 'Check results' : showApp ? 'App and country checks' : 'Country checks'}
  >
    {#snippet right()}
      {#if onCheck}
        <Button size="sm" variant="outline" class="h-7" disabled={checking} onclick={onCheck}>
          {checking ? 'Checking…' : 'Check now'}
        </Button>
      {/if}
    {/snippet}
    <p class="text-muted-foreground m-0 px-4 pb-3 text-[13px] sm:px-[18px]">{note}</p>
    {#if rows.length === 0 || nothing}
      <p class="text-muted-foreground border-border/70 m-0 border-t px-4 py-3 text-sm sm:px-[18px]">
        {empty}
      </p>
    {:else}
      <!-- Use the available width inside the admin layout. -->
      {#if fitsTable}
        <div class="border-border/70 hidden border-t @min-[760px]:block">
          <table class="w-full border-collapse text-[13.5px]" data-testid="checks-matrix">
            <thead>
              <tr class="text-muted-foreground text-left text-[11.5px] font-semibold">
                <th class="px-3 py-2 ps-4 font-semibold [overflow-wrap:anywhere] sm:ps-[18px]">
                  {CHECKS_WORDS.transport}
                </th>
                {#if showApp}
                  <th class="px-3 py-2 font-semibold [overflow-wrap:anywhere]">
                    {CHECKS_WORDS.app}
                  </th>
                {/if}
                {#each countries as cc (cc)}
                  <th class="px-3 py-2 font-semibold [overflow-wrap:anywhere]">
                    <span class="inline-flex items-center gap-1.5">
                      <Flag code={cc} decorative />{countryName(cc, 'en')}
                    </span>
                  </th>
                {/each}
                <th class="w-10 px-3 py-2"><span class="sr-only">Open</span></th>
              </tr>
            </thead>
            <tbody>
              {#each rows as r (r.tag)}
                {@const isOpen = open === r.tag}
                <tr
                  class={cn(
                    'border-border/70 hover:bg-accent/40 cursor-pointer border-t align-top',
                    isOpen && 'bg-accent/40',
                  )}
                  onclick={() => toggle(r.tag)}
                >
                  <td class="min-w-[160px] [overflow-wrap:anywhere] px-3 py-2.5 ps-4 sm:ps-[18px]">
                    <b class="font-semibold">{r.name}</b>
                    <span class="text-muted-foreground/80 block font-mono text-xs">{r.where}</span>
                  </td>
                  {#if showApp}
                    <td class="px-3 py-2.5">
                      {@render cell(r.app, `${r.name}, ${CHECKS_WORDS.app}`)}
                    </td>
                  {/if}
                  {#each countries as cc (cc)}
                    <td class="px-3 py-2.5">
                      {@render cell(r.countries[cc], `${r.name}, ${countryName(cc, 'en')}`)}
                    </td>
                  {/each}
                  <td class="px-3 py-2.5 pe-4">
                    <button
                      type="button"
                      class="text-muted-foreground hover:text-foreground grid size-7 place-items-center rounded-md"
                      aria-expanded={isOpen}
                      aria-controls={`${uid}-${r.tag}`}
                      aria-label={CHECKS_WORDS.open(r.name)}
                      onclick={(e) => {
                        e.stopPropagation();
                        toggle(r.tag);
                      }}
                    >
                      <ChevronDown
                        class={cn('size-4 transition-transform', isOpen && 'rotate-180')}
                      />
                    </button>
                  </td>
                </tr>
                {#if isOpen}
                  <tr id={`${uid}-${r.tag}`} class="bg-accent/20">
                    <td colspan={countries.length + (showApp ? 3 : 2)} class="p-0">
                      {@render details(r)}
                    </td>
                  </tr>
                {/if}
              {/each}
            </tbody>
          </table>
        </div>
      {/if}
      <!-- Narrow content or many countries: a block per transport -->
      <ul
        class={cn(
          'border-border/70 m-0 list-none divide-y border-t p-0 [overflow-wrap:anywhere]',
          fitsTable && '@min-[760px]:hidden',
        )}
      >
        {#each rows as r (r.tag)}
          {@const isOpen = open === r.tag}
          <li>
            <button
              type="button"
              class="flex min-h-11 w-full items-center justify-between gap-3 px-4 py-2.5 text-start"
              aria-expanded={isOpen}
              onclick={() => toggle(r.tag)}
            >
              <span class="min-w-0">
                <b class="block text-sm font-semibold">{r.name}</b>
                <span class="text-muted-foreground block font-mono text-xs">{r.where}</span>
              </span>
              <ChevronDown
                class={cn('text-muted-foreground size-4 shrink-0', isOpen && 'rotate-180')}
              />
            </button>
            <dl
              class="m-0 grid grid-cols-[minmax(0,1fr)_auto] gap-x-2 gap-y-2 px-4 pb-3 [overflow-wrap:anywhere] @min-[520px]:grid-cols-[repeat(2,minmax(0,1fr)_auto)] @min-[840px]:grid-cols-[repeat(3,minmax(0,1fr)_auto)]"
            >
              {#if showApp}
                <dt class="text-muted-foreground text-xs">{CHECKS_WORDS.app}</dt>
                <dd class="m-0 justify-self-end">
                  {@render cell(r.app, `${r.name}, ${CHECKS_WORDS.app}`)}
                </dd>
              {/if}
              {#each countries as cc (cc)}
                <dt class="text-muted-foreground flex items-center gap-1.5 text-xs">
                  <Flag code={cc} decorative />{countryName(cc, 'en')}
                </dt>
                <dd class="m-0 justify-self-end">
                  {@render cell(r.countries[cc], `${r.name}, ${countryName(cc, 'en')}`)}
                </dd>
              {/each}
            </dl>
            {#if isOpen}<div class="border-border/70 border-t">{@render details(r)}</div>{/if}
          </li>
        {/each}
      </ul>
    {/if}
  </Card>
</div>
