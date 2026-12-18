<script lang="ts">
  /**
   * The node-local DNS resolver (docs/servers.md "The node-local DNS
   * resolver"): per backend, whether its profile sends members' DNS and
   * Freedom's own lookups to the resolver the node role runs on each node
   * (unbound on loopback), and its templates then name the placeholder
   * address. Off or On; On is refused until every node on the
   * backend reported the resolver ready, and a node no role runs blocks it
   * (FCP cannot confirm a resolver there, and without one the node would
   * answer no DNS). Off drains first: the templates go back at once, the node
   * rule stays until apps have had time to refresh, and "Take it out now" ends
   * the drain. Lives on Settings -> Backends -> Node DNS; its copy is in
   * ../lib/backendSettingsWords.ts.
   */
  import { createMutation, useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import ServerIcon from '@lucide/svelte/icons/server-cog';
  import { Button } from '@client/components/ui/button';
  import { apiErrorMessage } from '@client/lib/errors';
  import { resolverQuery, serverKeys, setResolverBackendState } from '@client/lib/serversApi';
  import type { ResolverBackendState, ResolverView } from '@shared/contracts/servers';
  import { ago } from '../lib/words';
  import Link from '@client/components/Link.svelte';
  import { edgesPaths } from '../../edges/lib/routes';
  import { RESOLVER_ABOUT, notSetUpLine } from '../lib/backendSettingsWords';
  import Card from '../ui/Card.svelte';
  import MoreText from '../../edges/components/MoreText.svelte';

  type Backend = ResolverView['backends'][number];

  const qc = useQueryClient();
  const resolver = resolverQuery();
  const refresh = () => void qc.invalidateQueries({ queryKey: serverKeys.resolver });

  let now = $state(Date.now());
  $effect(() => {
    const timer = setInterval(() => (now = Date.now()), 60_000);
    return () => clearInterval(timer);
  });

  const errorDetails = (err: unknown) =>
    (err as { payload?: { error?: { details?: Record<string, unknown> } } })?.payload?.error
      ?.details ?? {};

  const setState = createMutation(() => ({
    mutationFn: (a: { id: string; state: ResolverBackendState; immediately?: boolean }) =>
      setResolverBackendState(a.id, { state: a.state, immediately: a.immediately }),
    onSuccess: refresh,
    onError: (err) => {
      const nodes = errorDetails(err).nodes;
      const list = Array.isArray(nodes) ? `: ${nodes.join(', ')}` : '';
      toast.error('Could not change it', { description: `${apiErrorMessage(err)}${list}` });
      refresh();
    },
  }));

  const STATES: { id: ResolverBackendState; label: string }[] = [
    { id: 'off', label: 'Off' },
    { id: 'active', label: 'On' },
  ];

  const count = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;

  /** `a`, `a and b`, `a, b and c`. */
  function namesOf(nodes: readonly { name: string }[]): string {
    const n = nodes.map((x) => x.name);
    return n.length < 2 ? (n[0] ?? '') : `${n.slice(0, -1).join(', ')} and ${n[n.length - 1]}`;
  }

  /** The one line about the backend's nodes. */
  function nodesLine(b: Backend): string {
    if (b.nodes.length === 0) return 'No nodes on this backend yet.';
    const role = b.nodes.filter((n) => n.state !== 'unverified');
    const ready = role.filter((n) => n.state === 'ready');
    const parts: string[] = [];
    if (role.length) {
      const newest = Math.max(0, ...ready.map((n) => n.verifiedAt ?? 0));
      parts.push(
        `Resolver ready on ${ready.length} of ${count(role.length, 'node', 'nodes')}` +
          (newest ? `, last reported ${ago(Math.max(0, now - newest))}` : ''),
      );
    }
    const other = b.nodes.filter((n) => n.state === 'unverified');
    if (other.length)
      parts.push(`The node role does not run ${namesOf(other)}, so it cannot be turned on yet`);
    if (other.some((n) => n.reason === 'adopted'))
      parts.push('Hand an adopted node to the node role from its node page');
    return `${parts.join('. ')}.`;
  }

  const REFUSALS: Record<string, string> = {
    tag_collision: 'its config already uses names FCP needs',
    foreign_dns: 'its config already has its own DNS settings',
    scripted_routing: 'its config picks outbounds with a script',
    no_outbounds: 'its config has no outbound',
    not_a_config: 'its config could not be read',
  };

  const dateOf = (ms: number) =>
    new Date(ms).toLocaleDateString(undefined, { month: 'short', day: 'numeric' });

  /** What members' apps are told now. */
  function templatesLine(b: Backend, placeholder: string): string | null {
    if (b.state === 'draining' && b.drainUntil)
      return `Off. App configs name the usual resolver again; the nodes keep answering DNS until ${dateOf(b.drainUntil)} for apps that have not refreshed yet.`;
    if (b.state !== 'active') return null;
    return b.templatesViaNode
      ? `App configs send DNS to ${placeholder}, which only the nodes answer.`
      : 'App configs switch to the nodes once the config below is written.';
  }

  function profileLine(b: Backend): string | null {
    const p = b.profiles[0];
    if (!p) return b.state === 'active' ? 'Not written to the config yet.' : null;
    if (p.state === 'refused')
      return `Not written: ${REFUSALS[p.reason ?? ''] ?? 'refused'}${p.carried ? ' (the earlier setting is still there)' : ''}.`;
    if (p.state === 'removing') return 'Taking it out of the config.';
    if (p.state === 'pending') return 'Writing it to the config.';
    return 'In the config: DNS goes to each node.';
  }

  const setUp = $derived(resolver.data?.backends.filter((b) => b.setUp) ?? []);
  const notSetUp = $derived(
    notSetUpLine(resolver.data?.backends.filter((b) => !b.setUp).map((b) => b.name) ?? []),
  );
</script>

<Card label="Node DNS" icon={ServerIcon} foot={notSetUp ? notSetUpFoot : undefined}>
  <div class="flex flex-col gap-4 px-4 pb-4 text-sm sm:px-[18px]">
    <p class="text-muted-foreground m-0"><MoreText text={RESOLVER_ABOUT} /></p>
    {#if resolver.isError}
      <p role="alert">
        Could not load node DNS. <button
          type="button"
          class="underline min-h-11"
          onclick={() => resolver.refetch()}
        >
          Retry
        </button>
      </p>
    {:else if resolver.data && !resolver.data.manageEnabled}
      <p class="text-muted-foreground m-0 rounded-md border px-3 py-2">
        Read only.
        <Link
          href={edgesPaths.settings({ field: 'manage.enabled' })}
          class="text-primary underline underline-offset-4"
        >
          Allow backend changes in Everyday
        </Link>
      </p>
    {/if}
  </div>

  {#each setUp as b (b.id)}
    {@const d = resolver.data!}
    <div class="border-border/70 space-y-1.5 border-t px-4 py-3 text-sm sm:px-[18px]">
      <div class="flex flex-wrap items-center justify-between gap-2">
        <span class="min-w-0 truncate font-medium">{b.name}</span>
        <div
          class="flex flex-wrap gap-1 [&_button]:max-sm:min-h-11"
          role="group"
          aria-label={`Node DNS on ${b.name}`}
        >
          {#each STATES as s (s.id)}
            {@const pressed = b.state === s.id || (s.id === 'off' && b.state === 'draining')}
            <Button
              size="sm"
              variant={pressed ? 'default' : 'outline'}
              aria-pressed={pressed}
              disabled={!d.manageEnabled || setState.isPending || pressed}
              onclick={() => setState.mutate({ id: b.id, state: s.id })}
            >
              {s.label}
            </Button>
          {/each}
          {#if b.state === 'draining'}
            <Button
              size="sm"
              variant="outline"
              disabled={!d.manageEnabled || setState.isPending}
              onclick={() => setState.mutate({ id: b.id, state: 'off', immediately: true })}
            >
              Take it out now
            </Button>
          {/if}
        </div>
      </div>
      {#if setState.isError && setState.variables?.id === b.id}
        <p role="alert" class="text-destructive">
          Could not change it. {apiErrorMessage(setState.error)}
        </p>
      {/if}
      <p class="text-muted-foreground m-0 text-xs">{nodesLine(b)}</p>
      {#if templatesLine(b, d.placeholder)}
        <p class="text-muted-foreground m-0 text-xs">{templatesLine(b, d.placeholder)}</p>
      {/if}
      {#if b.state !== 'off'}
        {#each b.attention as name (name)}
          <p class="text-warning m-0 text-xs">
            {name}: resolver not confirmed. Run the node role on it again. Until then it cannot go
            live.
          </p>
        {/each}
      {:else}
        {#each b.nodes.filter((n) => n.state === 'waiting') as n (n.name)}
          <p class="text-warning m-0 text-xs">
            {n.name}: waiting for the node role to report the resolver.
          </p>
        {/each}
      {/if}
      {#if profileLine(b)}
        <p class="text-muted-foreground m-0 text-xs">{profileLine(b)}</p>
      {/if}
    </div>
  {/each}
</Card>

{#snippet notSetUpFoot()}{notSetUp}{/snippet}
