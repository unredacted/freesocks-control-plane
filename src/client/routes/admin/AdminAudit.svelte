<script lang="ts" module>
  /**
   * Recursively redact known sensitive fields client-side before showing the
   * audit payload. Server-side audit records may carry sensitive values (IP
   * hashes, token prefixes, raw payloads). Admins can reveal a single row on
   * demand, but nothing sensitive renders by default.
   */
  const SENSITIVE_KEYS = new Set([
    'ipHash',
    'ip_hash',
    'ip',
    'tokenPrefix',
    'token_prefix',
    'plaintext',
    'token',
    'rawPayload',
    'raw_payload',
  ]);

  export function redact(value: unknown): unknown {
    if (value === null || value === undefined) return value;
    if (Array.isArray(value)) return value.map(redact);
    if (typeof value === 'object') {
      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
        out[k] = SENSITIVE_KEYS.has(k) ? '[REDACTED]' : redact(v);
      }
      return out;
    }
    return value;
  }
</script>

<script lang="ts">
  import AdminLayout from './AdminLayout.svelte';
  import { Button } from '@client/components/ui/button';
  import { Input } from '@client/components/ui/input';
  import * as Select from '@client/components/ui/select';
  import { Skeleton } from '@client/components/ui/skeleton';
  import AuditRow from './AuditRow.svelte';
  import { auditRepeatKey, collapseRepeats } from '../../lib/collapseRepeats';
  import { adminAuditQuery } from '../../lib/queries';
  import AdminListState from './AdminListState.svelte';

  import ArrowLeft from '@lucide/svelte/icons/arrow-left';
  import Link from '@client/components/Link.svelte';
  import { router } from '@client/stores/router.svelte';
  import { searchParam, setSearchParams } from '@client/lib/urlState.svelte';
  import { serverAuditContext } from './servers/lib/serverAudit';

  const ACTOR_OPTIONS = ['', 'system', 'admin', 'member', 'anonymous', 'webhook'] as const;
  const context = $derived(serverAuditContext(router.searchParams));
  const scope = searchParam('scope');
  const target = $derived(scope.value === 'all' ? undefined : context?.target);
  const action = searchParam('action');
  const actor = searchParam('actorType');
  const since = searchParam('since');
  const actorType = $derived(ACTOR_OPTIONS.find((a) => a === actor.value) ?? '');
  const actionFilter = $derived(action.value);
  let actionInput = $derived(actionFilter);
  const sinceMs = $derived(
    Number.isFinite(Date.parse(since.value)) ? String(Date.parse(since.value)) : '',
  );

  // The API selects one index (target, then action, then actor). Apply the
  // remaining conditions to every loaded page, keeping the original cursor.
  const audit = adminAuditQuery(() => ({
    target,
    action: target ? '' : actionFilter,
    actorType: target || actionFilter ? '' : actorType,
    since: sinceMs,
  }));
  const entries = $derived(
    (audit.data?.pages.flatMap((p) => p.entries) ?? []).filter(
      (entry) =>
        (!actionFilter || entry.action === actionFilter) &&
        (!actorType || entry.actorType === actorType),
    ),
  );
  // The same event again and again in a row reads as one row with a count. Only
  // the same TARGET folds, except a server change: each retry of it is a new
  // op (a new target id), so those fold on what they did, not which op it was.
  let groups = $derived(collapseRepeats(entries, auditRepeatKey));
  const hasFilters = $derived(!!actionFilter || !!actorType || !!since.value);

  function clearFilters() {
    actionInput = '';
    setSearchParams({ action: null, actorType: null, since: null });
  }
</script>

<AdminLayout>
  <div class="touch-44 min-w-0">
    {#if context}
      <Link
        href={context.back.href}
        class="text-primary mb-2 inline-flex items-center gap-1 text-sm font-medium hover:underline"
      >
        <ArrowLeft class="size-4" aria-hidden="true" />
        {context.back.label}
      </Link>
    {/if}
    <h1 class="font-display text-2xl font-bold tracking-tight">Audit log</h1>
    {#if context}
      <div class="mt-3 flex flex-wrap gap-1" role="group" aria-label="Audit scope">
        {#each [context.label, 'All targets'] as label, i (label)}
          <Button
            size="sm"
            variant={!!target === (i === 0) ? 'default' : 'outline'}
            aria-pressed={!!target === (i === 0)}
            onclick={() => (scope.value = i ? 'all' : null)}
          >
            {label}
          </Button>
        {/each}
      </div>
    {/if}

    <form
      class="my-4 grid grid-cols-2 items-end gap-2 sm:flex sm:flex-wrap"
      onsubmit={(e) => {
        e.preventDefault();
        action.value = actionInput.trim();
        actionInput = actionInput.trim();
      }}
    >
      <div class="col-span-2 min-w-0 sm:flex-1 sm:min-w-48">
        <label class="mb-1 block text-xs font-medium" for="audit-action">Exact action</label>
        <Input id="audit-action" placeholder="e.g. admin.user.disable" bind:value={actionInput} />
      </div>
      <div class="min-w-0">
        <label for="audit-actor" class="mb-1 block text-xs font-medium">Actor</label>
        <Select.Root type="single" value={actorType} onValueChange={(v) => (actor.value = v)}>
          <Select.Trigger id="audit-actor" class="w-full sm:w-36">
            {actorType || 'Any actor'}
          </Select.Trigger>
          <Select.Content>
            {#each ACTOR_OPTIONS as opt (opt)}
              <Select.Item value={opt}>{opt || 'Any actor'}</Select.Item>
            {/each}
          </Select.Content>
        </Select.Root>
      </div>
      <div class="min-w-0">
        <label class="mb-1 block text-xs font-medium" for="audit-since">Since (UTC)</label>
        <Input
          id="audit-since"
          type="date"
          class="w-full min-w-0 px-1.5 sm:w-40"
          value={since.value}
          onchange={(e) => (since.value = e.currentTarget.value)}
        />
      </div>
      <Button type="submit">Apply</Button>
      {#if hasFilters || actionInput}
        <Button type="button" variant="ghost" onclick={clearFilters}>Clear</Button>
      {/if}
    </form>
    {#if audit.isPending}
      <div class="space-y-2">
        {#each Array(5) as _, i (i)}
          <Skeleton class="h-20 w-full" />
        {/each}
      </div>
    {:else if audit.isError}
      <AdminListState error={audit.error} onRetry={() => void audit.refetch()} />
    {:else}
      {#if entries.length === 0}
        <AdminListState
          emptyText={audit.hasNextPage
            ? 'No matches in the entries loaded so far. Load more to check older entries.'
            : hasFilters
              ? 'No matches. Clear the filters or try another action.'
              : target
                ? 'No entries for this target yet. Choose All targets to see other activity.'
                : 'No audit entries yet.'}
        />
      {/if}
      {#if entries.length}
        <p class="text-muted-foreground mb-2 text-xs">
          Sensitive fields are hidden until you show the raw payload.
        </p>
      {/if}
      <div class="space-y-2">
        {#each groups as g (g.item.id)}
          <AuditRow
            entry={g.item}
            repeat={g.count > 1 ? { count: g.count, firstAt: g.last.createdAt } : null}
          />
        {/each}
      </div>
      {#if audit.hasNextPage}
        <div class="mt-4 flex justify-center">
          <Button
            variant="outline"
            onclick={() => audit.fetchNextPage()}
            disabled={audit.isFetchingNextPage}
          >
            {audit.isFetchingNextPage ? 'Loading…' : 'Load more'}
          </Button>
        </div>
      {/if}
    {/if}
  </div>
</AdminLayout>
