<script lang="ts">
  /**
   * Egress routes (docs/servers.md "Egress routes"): the sites Freedom modes
   * send out through Cloudflare WARP on each node instead of the node's own
   * address, and each backend's stage: Off, Provision (the node role installs
   * WARP on its next run), Active (the backend's config routes the sites
   * through it). Lives on Servers -> Backends, below Node logging privacy.
   */
  import { createMutation, useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import {
    Card,
    CardHeader,
    CardTitle,
    CardDescription,
    CardContent,
  } from '@client/components/ui/card';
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
      toast.error('Could not save the sites', { description: apiErrorMessage(err) });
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
</script>

<Card>
  <CardHeader>
    <CardTitle class="text-base">Egress routes</CardTitle>
    <CardDescription>
      Sends the sites below from Freedom modes out through Cloudflare WARP on each node, instead of
      the node's own address. Some sites, Google among them, refuse datacenter addresses. Privacy
      modes never use it. If WARP stops answering on a node, new connections to these sites go out
      directly within about a minute. Connections already open stay where they are.
    </CardDescription>
  </CardHeader>
  <CardContent class="space-y-5 text-sm">
    {#if egress.isError}
      <p class="text-muted-foreground">Could not load egress routes.</p>
    {:else if egress.data}
      {@const d = egress.data}
      {#if !d.manageEnabled}
        <p class="rounded-md border px-3 py-2 text-muted-foreground">
          Server changes are switched off in Servers settings, so nothing here can be changed.
        </p>
      {/if}

      <div class="space-y-2">
        <label class="block text-xs text-muted-foreground" for="egress-sites">
          Sites, one per line: <code>domain:example.com</code> (the site and everything under it) or
          <code>full:www.example.com</code>
          (that name only). At most {d.maxRules}.
        </label>
        <textarea
          id="egress-sites"
          rows={8}
          value={text}
          oninput={(e) => (draft = (e.currentTarget as HTMLTextAreaElement).value)}
          disabled={!d.manageEnabled}
          spellcheck="false"
          class="w-full rounded-md border border-input bg-background px-3 py-2 font-mono text-xs"
        ></textarea>
        {#if lineErrors.length}
          <ul class="space-y-0.5 text-xs text-destructive">
            {#each lineErrors as e (e.line)}
              <li>Line {e.line} ({lines[e.line - 1]?.trim() ?? ''}): {e.error}</li>
            {/each}
          </ul>
        {/if}
        <div class="flex flex-wrap gap-2">
          <Button
            size="sm"
            disabled={!d.manageEnabled || !dirty || saveRules.isPending}
            onclick={() => saveRules.mutate(text.split('\n'))}
          >
            {saveRules.isPending ? 'Saving…' : 'Save sites'}
          </Button>
          <Button
            size="sm"
            variant="outline"
            disabled={!d.manageEnabled || text.trim() === d.defaults.rules.join('\n')}
            onclick={() => (draft = d.defaults.rules.join('\n'))}
          >
            Reset to defaults
          </Button>
          {#if dirty}
            <Button size="sm" variant="ghost" onclick={() => ((draft = null), (lineErrors = []))}>
              Discard
            </Button>
          {/if}
        </div>
      </div>

      <div class="flex items-start gap-3">
        <Switch
          id="egress-quic"
          class="mt-0.5"
          disabled={!d.manageEnabled || saveQuic.isPending}
          checked={d.config.dropQuic}
          onCheckedChange={(v: boolean) => saveQuic.mutate(v)}
        />
        <div class="space-y-0.5">
          <Label for="egress-quic">Drop QUIC to these sites</Label>
          <p class="text-xs text-muted-foreground">
            WARP here carries TCP only. With this on, QUIC to these sites is always dropped, even
            while WARP is down, and apps fall back to TCP.
          </p>
        </div>
      </div>

      <div class="space-y-3">
        {#each d.backends as b (b.id)}
          <div class="space-y-1.5 rounded-md border px-3 py-2.5">
            <div class="flex flex-wrap items-center justify-between gap-2">
              <span class="font-medium">{b.name}</span>
              {#if b.setUp}
                <div class="flex gap-1" role="group" aria-label={`Egress routes on ${b.name}`}>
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
              {/if}
            </div>
            {#if !b.setUp}
              <p class="text-xs text-muted-foreground">FCP has not set up this backend.</p>
            {:else if b.freedomTransports === 0}
              <p class="text-xs text-muted-foreground">This backend serves no Freedom mode.</p>
            {:else}
              {#if b.state !== 'off'}
                <p class="text-xs text-muted-foreground">{nodesLine(b)}</p>
                {#if b.state === 'active'}
                  {#each b.attention as name (name)}
                    <p class="text-xs text-amber-600 dark:text-amber-400">
                      {name}: WARP not confirmed. It sends these sites out directly until WARP
                      answers there.
                    </p>
                  {/each}
                {:else}
                  {#each b.nodes.filter((n) => n.state === 'waiting') as n (n.name)}
                    <p class="text-xs text-amber-600 dark:text-amber-400">
                      {n.name}: waiting for the node role to install WARP.
                    </p>
                  {/each}
                {/if}
              {/if}
              {@const pl = profileLine(b)}
              {#if pl}
                <p class="text-xs text-muted-foreground">{pl}</p>
              {/if}
            {/if}
          </div>
        {/each}
      </div>
    {/if}
  </CardContent>
</Card>

<AlertDialog.Root open={!!confirming} onOpenChange={(o) => !o && (confirming = null)}>
  <AlertDialog.Content>
    <AlertDialog.Header>
      <AlertDialog.Title>Route sites on {confirming?.name}?</AlertDialog.Title>
      <AlertDialog.Description>
        The node role does not run on these nodes, so FCP cannot tell whether WARP is on them:
        {confirming?.nodes
          .filter((n) => n.state === 'unverified')
          .map((n) => n.name)
          .join(', ')}. Install WARP on them first. Without it, those nodes keep sending these sites
        out directly.
      </AlertDialog.Description>
    </AlertDialog.Header>
    <AlertDialog.Footer>
      <AlertDialog.Cancel>Cancel</AlertDialog.Cancel>
      <AlertDialog.Action
        onclick={() =>
          confirming && setState.mutate({ id: confirming.id, state: 'active', ack: true })}
      >
        Route sites
      </AlertDialog.Action>
    </AlertDialog.Footer>
  </AlertDialog.Content>
</AlertDialog.Root>
