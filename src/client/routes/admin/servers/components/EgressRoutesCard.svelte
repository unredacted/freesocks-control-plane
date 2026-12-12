<script lang="ts">
  /**
   * Egress routes (docs/servers.md "Egress routes"): the sites Freedom modes
   * send out through Cloudflare WARP on each node instead of the node's own
   * address, and each backend's stage: Off, Provision (the node role installs
   * WARP on its next run), Active (the backend's config routes the sites
   * through it). Lives on Settings -> Backends, below Node logging privacy;
   * its copy is in ../lib/backendSettingsWords.ts (one sentence shows, the
   * rest under More). Backends FCP has not set up fold into one last line.
   */
  import { createMutation, useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import RouteIcon from '@lucide/svelte/icons/route';
  import { Button } from '@client/components/ui/button';
  import { Switch } from '@client/components/ui/switch';
  import { Label } from '@client/components/ui/label';
  import * as AlertDialog from '@client/components/ui/alert-dialog';
  import { apiErrorMessage } from '@client/lib/errors';
  import {
    egressQuery,
    patchEgress,
    serverKeys,
    setEgressBackendState,
  } from '@client/lib/serversApi';
  import type { EgressBackendState, EgressView } from '@shared/contracts/servers';
  import { ago } from '../lib/words';
  import Link from '@client/components/Link.svelte';
  import { edgesPaths } from '../../edges/lib/routes';
  import {
    EGRESS_ABOUT,
    EGRESS_QUIC_HELP,
    EGRESS_SITES_HELP,
    notSetUpLine,
  } from '../lib/backendSettingsWords';
  import Card from '../ui/Card.svelte';
  import MoreText from '../../edges/components/MoreText.svelte';

  type Backend = EgressView['backends'][number];

  const qc = useQueryClient();
  const egress = egressQuery();
  const refresh = () => void qc.invalidateQueries({ queryKey: serverKeys.egress });

  let now = $state(Date.now());
  $effect(() => {
    const timer = setInterval(() => (now = Date.now()), 60_000);
    return () => clearInterval(timer);
  });

  // The sites as typed: seeded from the saved list, until the admin edits it.
  let draft = $state<string | null>(null);
  const saved = $derived(egress.data?.config.rules.join('\n') ?? '');
  const text = $derived(draft ?? saved);
  const dirty = $derived(draft !== null && draft.trim() !== saved.trim());
  let lineErrors = $state<{ line: number; error: string }[]>([]);

  function editSites(value: string | null) {
    draft = value;
    lineErrors = [];
    saveRules.reset();
  }

  const errorDetails = (err: unknown) =>
    (err as { payload?: { error?: { details?: Record<string, unknown> } } })?.payload?.error
      ?.details ?? {};

  const saveRules = createMutation(() => ({
    mutationFn: (rules: string[]) => patchEgress({ rules }),
    onSuccess: () => {
      draft = null;
      lineErrors = [];
      toast.success('Sites saved');
      refresh();
    },
    onError: (err) => {
      const refused = errorDetails(err).refused;
      lineErrors = Array.isArray(refused) ? (refused as { line: number; error: string }[]) : [];
    },
  }));
  const saveQuic = createMutation(() => ({
    mutationFn: (dropQuic: boolean) => patchEgress({ dropQuic }),
    onSuccess: refresh,
    onError: (err) => toast.error('Could not save', { description: apiErrorMessage(err) }),
  }));

  // Going Active over nodes no role runs asks first.
  let confirming = $state<Backend | null>(null);
  const setState = createMutation(() => ({
    mutationFn: (a: { id: string; state: EgressBackendState; ack?: boolean }) =>
      setEgressBackendState(a.id, { state: a.state, acknowledgeUnverified: a.ack }),
    onSuccess: () => {
      confirming = null;
      refresh();
    },
    onError: (err) => {
      const nodes = errorDetails(err).nodes;
      const list = Array.isArray(nodes) ? `: ${nodes.join(', ')}` : '';
      toast.error('Could not change it', { description: `${apiErrorMessage(err)}${list}` });
      refresh();
    },
  }));

  function choose(b: Backend, state: EgressBackendState) {
    if (state === 'active' && b.nodes.some((n) => n.state === 'unverified')) {
      confirming = b;
      return;
    }
    setState.mutate({ id: b.id, state });
  }

  const STATES: { id: EgressBackendState; label: string }[] = [
    { id: 'off', label: 'Off' },
    { id: 'provision', label: 'Install WARP' },
    { id: 'active', label: 'Route sites' },
  ];

  const count = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;

  /** `a`, `a and b`, `a, b and c`. */
  function namesOf(nodes: readonly { name: string }[]): string {
    const n = nodes.map((x) => x.name);
    return n.length < 2 ? (n[0] ?? '') : `${n.slice(0, -1).join(', ')} and ${n[n.length - 1]}`;
  }

  function nodesLine(b: Backend): string {
    const role = b.nodes.filter((n) => n.state !== 'unverified');
    if (b.nodes.length === 0) return 'No Freedom nodes on this backend.';
    const ready = role.filter((n) => n.state === 'ready');
    const parts: string[] = [];
    if (role.length) {
      const newest = Math.max(0, ...ready.map((n) => n.verifiedAt ?? 0));
      parts.push(
        `WARP ready on ${ready.length} of ${count(role.length, 'node', 'nodes')}` +
          (newest ? `, last checked ${ago(Math.max(0, now - newest))}` : ''),
      );
    }
    const other = b.nodes.filter((n) => n.state === 'unverified');
    if (other.length) parts.push(`The node role does not run ${namesOf(other)}`);
    // An adopted node can be handed to the role from its own page.
    if (other.some((n) => n.reason === 'adopted'))
      parts.push('Hand an adopted one to the node role from its node page');
    return `${parts.join('. ')}.`;
  }

  const REFUSALS: Record<string, string> = {
    tag_collision: 'its config already uses names FCP needs',
    foreign_observatory: 'its config already watches outbounds',
    scripted_routing: 'its config picks outbounds with a script',
    no_freedom_outbound: 'its config has no direct outbound to fall back to',
    not_a_config: 'its config could not be read',
  };

  function profileLine(b: Backend): string | null {
    const p = b.profiles[0];
    if (!p) return b.state === 'active' ? 'Routes not written yet.' : null;
    if (p.state === 'refused')
      return `Not routed: ${REFUSALS[p.reason ?? ''] ?? 'refused'}${p.carried ? ' (earlier routes are still there)' : ''}.`;
    if (p.state === 'removing') return 'Removing the routes.';
    if (p.state === 'pending') return 'Writing the routes.';
    const note = p.unsniffed.length
      ? ` Not recognized on ${p.unsniffed.join(', ')} (no sniffing).`
      : '';
    return `Routes in place.${note}`;
  }

  const lines = $derived(text.split('\n'));
  const setUp = $derived(egress.data?.backends.filter((b) => b.setUp) ?? []);
  const notSetUp = $derived(
    notSetUpLine(egress.data?.backends.filter((b) => !b.setUp).map((b) => b.name) ?? []),
  );
</script>

<Card label="Egress routes" icon={RouteIcon} foot={notSetUp ? notSetUpFoot : undefined}>
  <div class="flex flex-col gap-4 px-4 pb-4 text-sm sm:px-[18px]">
    <p class="text-muted-foreground m-0"><MoreText text={EGRESS_ABOUT} /></p>
    {#if egress.isError}
      <p role="alert">
        Could not load egress routes. <button
          type="button"
          class="underline min-h-11"
          onclick={() => egress.refetch()}
        >
          Retry
        </button>
      </p>
    {:else if egress.data}
      {@const d = egress.data}
      {#if !d.manageEnabled}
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

      <div class="flex flex-col gap-2">
        <div>
          <label class="block font-medium" for="egress-sites">
            Shared sites · {dirty
              ? 'Unsaved'
              : saved === d.defaults.rules.join('\n')
                ? 'Default list'
                : 'Custom list'}
          </label>
          <p class="text-muted-foreground m-0 text-xs">
            One per line, up to {d.maxRules}. <MoreText text={EGRESS_SITES_HELP} />
          </p>
        </div>
        <textarea
          id="egress-sites"
          rows={4}
          value={text}
          oninput={(e) => editSites(e.currentTarget.value)}
          disabled={!d.manageEnabled || saveRules.isPending}
          spellcheck="false"
          class="border-input bg-background w-full rounded-md border px-3 py-2 font-mono text-xs"
        ></textarea>
        {#if saveRules.isError && !lineErrors.length}
          <p role="alert" class="text-destructive">
            Sites were not saved. {apiErrorMessage(saveRules.error)}
          </p>
        {/if}
        {#if lineErrors.length}
          <ul aria-live="polite" class="text-destructive space-y-0.5 text-xs">
            {#each lineErrors as e (e.line)}
              <li>Line {e.line} ({lines[e.line - 1]?.trim() ?? ''}): {e.error}</li>
            {/each}
          </ul>
        {/if}
        {#if d.manageEnabled}
          <p class="m-0 text-xs text-muted-foreground">
            Save sites updates all routing backends. Review the defaults before saving a reset.
          </p>
          <div class="flex flex-wrap gap-2 [&_button]:max-sm:min-h-11">
            <Button
              size="sm"
              disabled={!dirty || saveRules.isPending}
              onclick={() => saveRules.mutate(text.split('\n'))}
            >
              {saveRules.isPending ? 'Saving…' : 'Save sites'}
            </Button>
            <Button
              size="sm"
              variant="outline"
              disabled={saveRules.isPending || text.trim() === d.defaults.rules.join('\n')}
              onclick={() => editSites(d.defaults.rules.join('\n'))}
            >
              Reset to defaults
            </Button>
            {#if dirty}
              <Button
                size="sm"
                variant="ghost"
                disabled={saveRules.isPending}
                onclick={() => editSites(null)}
              >
                Discard
              </Button>
            {/if}
          </div>
        {/if}
      </div>

      <div class="flex items-start gap-3">
        <Switch
          id="egress-quic"
          class="mt-0.5 relative max-sm:before:absolute max-sm:before:-inset-y-3 max-sm:before:-inset-x-1"
          aria-describedby="egress-quic-help"
          disabled={!d.manageEnabled || saveQuic.isPending}
          bind:checked={() => d.config.dropQuic, (v) => saveQuic.mutate(v)}
        />
        <div class="min-w-0 space-y-0.5">
          <Label for="egress-quic">Drop QUIC to these sites</Label>
          <p id="egress-quic-help" class="text-muted-foreground m-0 text-xs">
            Saves immediately for all routing backends. <MoreText text={EGRESS_QUIC_HELP} />
          </p>
        </div>
      </div>
      {#if saveQuic.isError}<p role="alert" class="text-destructive">
          Could not save QUIC. {apiErrorMessage(saveQuic.error)}
        </p>{/if}
      {#if setUp.length}
        <div class="border-t pt-3">
          <p class="m-0 font-medium">Routing by backend</p>
          <p class="m-0 text-xs text-muted-foreground">
            Install WARP on the next node run, then route the saved sites. If WARP fails, new
            connections go out directly.
          </p>
        </div>
      {/if}
    {/if}
  </div>

  {#each setUp as b (b.id)}
    {@const d = egress.data!}
    <div class="border-border/70 space-y-1.5 border-t px-4 py-3 text-sm sm:px-[18px]">
      <div class="flex flex-wrap items-center justify-between gap-2">
        <span class="min-w-0 truncate font-medium">{b.name}</span>
        <div
          class="flex flex-wrap gap-1 [&_button]:max-sm:min-h-11"
          role="group"
          aria-label={`Egress routes on ${b.name}`}
        >
          {#each STATES as s (s.id)}
            <Button
              size="sm"
              variant={b.state === s.id ? 'default' : 'outline'}
              aria-pressed={b.state === s.id}
              disabled={!d.manageEnabled || setState.isPending || b.state === s.id}
              onclick={() => choose(b, s.id)}
            >
              {s.label}
            </Button>
          {/each}
        </div>
      </div>
      {#if setState.isError && setState.variables?.id === b.id}
        <p role="alert" class="text-destructive">
          Could not change routing. {apiErrorMessage(setState.error)}
        </p>
      {/if}
      {#if b.freedomTransports === 0}
        <p class="text-muted-foreground m-0 text-xs">This backend serves no Freedom mode.</p>
      {:else}
        {#if b.state !== 'off'}
          <p class="text-muted-foreground m-0 text-xs">{nodesLine(b)}</p>
          {#if b.state === 'active'}
            {#each b.attention as name (name)}
              <p class="text-warning m-0 text-xs">
                {name}: WARP not confirmed. It sends these sites out directly until WARP answers
                there.
              </p>
            {/each}
          {:else}
            {#each b.nodes.filter((n) => n.state === 'waiting') as n (n.name)}
              <p class="text-warning m-0 text-xs">
                {n.name}: waiting for the node role to install WARP.
              </p>
            {/each}
          {/if}
        {/if}
        {@const pl = profileLine(b)}
        {#if pl}
          <p class="text-muted-foreground m-0 text-xs">{pl}</p>
        {/if}
      {/if}
    </div>
  {/each}
</Card>

{#snippet notSetUpFoot()}{notSetUp}{/snippet}

<AlertDialog.Root open={!!confirming} onOpenChange={(o) => !o && (confirming = null)}>
  <AlertDialog.Content>
    <AlertDialog.Header>
      <AlertDialog.Title class="[overflow-wrap:anywhere]">
        Route sites on {confirming?.name}?
      </AlertDialog.Title>
      <AlertDialog.Description class="[overflow-wrap:anywhere]">
        The node role does not run on these nodes, so FCP cannot tell whether WARP is on them:
        {confirming?.nodes
          .filter((n) => n.state === 'unverified')
          .map((n) => n.name)
          .join(', ')}. Install WARP on them first. Without it, those nodes keep sending these sites
        out directly.
      </AlertDialog.Description>
    </AlertDialog.Header>
    <AlertDialog.Footer>
      <AlertDialog.Cancel class="max-sm:min-h-11">Cancel</AlertDialog.Cancel>
      <AlertDialog.Action
        class="max-sm:min-h-11"
        disabled={setState.isPending}
        onclick={() =>
          confirming && setState.mutate({ id: confirming.id, state: 'active', ack: true })}
      >
        Route sites
      </AlertDialog.Action>
    </AlertDialog.Footer>
  </AlertDialog.Content>
</AlertDialog.Root>
