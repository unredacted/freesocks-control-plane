<script lang="ts">
  /**
   * Operator landing dashboard (`/admin`). Consumes the shared
   * GET /api/v1/admin/status snapshot (the same endpoint the Ansible role
   * health-gates on): a backend-healthcheck-freshness strip, member counts by
   * status, total issued keys, and a per-backend health/key backend. Read-only
   * and non-secret - there is never a backend `config` in this payload.
   */
  import AdminLayout from './AdminLayout.svelte';
  import { Card, CardHeader, CardTitle, CardContent } from '@client/components/ui/card';
  import { Skeleton } from '@client/components/ui/skeleton';
  import AdminListState from './AdminListState.svelte';
  import { adminStatusQuery } from '../../lib/queries';
  import { formatDateTime } from '../../lib/i18n/format';
  import { formatBytes } from '../../lib/utils';
  import CheckCircle from '@lucide/svelte/icons/check-circle';
  import TriangleAlert from '@lucide/svelte/icons/triangle-alert';
  import ShieldAlert from '@lucide/svelte/icons/shield-alert';

  const status = adminStatusQuery();

  function backendTone(b: { healthy: boolean; isActive: boolean }) {
    if (!b.isActive) return { label: 'Inactive', tone: 'bg-muted text-muted-foreground' };
    return b.healthy
      ? { label: 'Healthy', tone: 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400' }
      : { label: 'Stale', tone: 'bg-amber-500/15 text-amber-600 dark:text-amber-400' };
  }

  /** "2/3 nodes": enabled nodes online, of all enabled ones (as Servers counts them). */
  function nodesText(f: { nodesOnline: number | null; nodesTotal: number | null }): string {
    if (f.nodesOnline == null || f.nodesTotal == null) return 'nodes unknown';
    return `${f.nodesOnline}/${f.nodesTotal} nodes`;
  }

  // --- Scheduled-jobs (cron) freshness -------------------------------------
  type CronState = 'ok' | 'stale' | 'pending';
  const cronOrder: Record<CronState, number> = { stale: 0, pending: 1, ok: 2 };

  function cronTone(state: CronState) {
    if (state === 'stale')
      return { label: 'Stale', tone: 'bg-amber-500/15 text-amber-600 dark:text-amber-400' };
    if (state === 'pending') return { label: 'Pending', tone: 'bg-muted text-muted-foreground' };
    return { label: 'OK', tone: 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400' };
  }

  /** Humanize a cron cadence (all jobs are 10m / 15m / 1h / 6h / daily). */
  function fmtEvery(ms: number): string {
    if (ms < 3_600_000) return `${Math.round(ms / 60_000)}m`;
    if (ms < 86_400_000) return `${Math.round(ms / 3_600_000)}h`;
    return 'daily';
  }

  /** Relative "last ran" from an age in seconds. */
  function ago(seconds: number | null): string {
    if (seconds == null) return 'never';
    if (seconds < 90) return `${seconds}s ago`;
    if (seconds < 5400) return `${Math.round(seconds / 60)}m ago`;
    if (seconds < 129600) return `${Math.round(seconds / 3600)}h ago`;
    return `${Math.round(seconds / 86400)}d ago`;
  }

  // --- Session protection --------------------------------------------------
  /** Why a browser signed in without a session key (sessionPosture.ts reasons). */
  const UNBOUND_REASON_LABELS: Record<string, string> = {
    'no-worker': 'no Web Worker support',
    'worker-error': 'signer crashed',
    timeout: 'signer too slow',
    storage: 'browser storage blocked',
    crypto: 'WebCrypto key generation failed',
    other: 'other signer error',
    unreported: 'older app build or a client that is not the web app',
  };

  /** Non-zero reasons, largest first. */
  function unboundRows(byReason: Record<string, number>): { reason: string; count: number }[] {
    return Object.entries(byReason)
      .filter(([, n]) => n > 0)
      .map(([reason, count]) => ({ reason, count }))
      .sort((a, b) => b.count - a.count);
  }

  /** Sort attention-first: failing, then stale, then pending, then ok (stable). */
  function cronsSorted<T extends { state: CronState; failing?: boolean }>(
    crons: readonly T[],
  ): T[] {
    return [...crons].sort(
      (a, b) =>
        Number(b.failing ?? false) - Number(a.failing ?? false) ||
        cronOrder[a.state] - cronOrder[b.state],
    );
  }
</script>

{#snippet stat(label: string, value: number)}
  <Card>
    <CardContent class="py-4">
      <div class="text-2xl font-bold tabular-nums">{value}</div>
      <div class="mt-0.5 text-xs text-muted-foreground">{label}</div>
    </CardContent>
  </Card>
{/snippet}

<AdminLayout>
  <h1 class="text-2xl font-bold mb-6">Dashboard</h1>

  {#if status.isPending}
    <div class="space-y-4">
      <Skeleton class="h-16 w-full" />
      <div class="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        {#each Array(4) as _, i (i)}<Skeleton class="h-24 w-full" />{/each}
      </div>
      <Skeleton class="h-40 w-full" />
    </div>
  {:else if status.isError}
    <AdminListState error={status.error} onRetry={() => void status.refetch()} />
  {:else if status.data}
    {@const s = status.data}

    <!-- Backend-healthcheck freshness: the operator's "is routing alive?" signal. -->
    <div
      class="mb-6 flex items-center gap-2.5 rounded-xl border px-4 py-3 text-sm {s.healthcheck.ok
        ? 'border-emerald-500/40 bg-emerald-500/10'
        : 'border-amber-500/40 bg-amber-500/10'}"
    >
      {#if s.healthcheck.ok}
        <CheckCircle class="size-4 shrink-0 text-emerald-600 dark:text-emerald-400" />
        <span>
          Backend healthcheck is current - last successful probe
          {s.healthcheck.staleSeconds != null ? `${s.healthcheck.staleSeconds}s ago` : 'recently'}.
        </span>
      {:else}
        <TriangleAlert class="size-4 shrink-0 text-amber-600 dark:text-amber-400" />
        <span>
          No recent backend healthcheck{s.healthcheck.lastOkAt
            ? ` (last OK ${formatDateTime(s.healthcheck.lastOkAt)})`
            : ''}. The backend-healthcheck cron or the backends may be down.
        </span>
      {/if}
    </div>

    <!-- Backend push-drift: users whose tier/status never reached the panel. Only
         shown when there's drift; links to the drift-filtered users list. -->
    {#if s.backendDrift > 0}
      <a
        href="/admin/users?drift=true"
        class="mb-6 flex items-center gap-2.5 rounded-xl border border-amber-500/40 bg-amber-500/10 px-4 py-3 text-sm text-amber-700 hover:bg-amber-500/15 dark:text-amber-300"
      >
        <TriangleAlert class="size-4 shrink-0 text-amber-600 dark:text-amber-400" />
        <span>
          {s.backendDrift}
          {s.backendDrift === 1 ? 'user has' : 'users have'} unresolved backend drift - the panel may
          be out of sync with their entitlement. Review and Resync →
        </span>
      </a>
    {/if}

    <!-- Mirror sync (Admin -> Storage): shown once any member holds a mirror,
         amber while copies stay out of sync past the bound. -->
    {#if s.mirrors && s.mirrors.counts.total > 0}
      {@const m = s.mirrors}
      <a
        href="/admin/storage"
        class="mb-6 flex flex-wrap items-center gap-x-4 gap-y-1 rounded-xl border px-4 py-3 text-sm hover:bg-muted/40 {m.attention
          ? 'border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300'
          : ''}"
      >
        {#if m.attention}
          <TriangleAlert class="size-4 shrink-0 text-amber-600 dark:text-amber-400" />
        {:else}
          <CheckCircle class="size-4 shrink-0 text-emerald-600 dark:text-emerald-400" />
        {/if}
        <span class="font-medium">Mirrors</span>
        <span class="tabular-nums">{m.counts.inSync} in sync</span>
        {#if m.counts.stale > 0}<span class="tabular-nums">{m.counts.stale} stale</span>{/if}
        {#if m.counts.failing > 0}<span class="tabular-nums">{m.counts.failing} failing</span>{/if}
        {#if m.counts.never > 0}<span class="tabular-nums">{m.counts.never} not uploaded</span>{/if}
        {#if m.attention}<span>Some have been out of sync too long. Review →</span>{/if}
      </a>
    {/if}

    <!-- Fronted nodes (docs/edges.md): a one-line status when any origin exists. -->
    {#if s.relays.total > 0}
      <a
        href="/admin/servers"
        class="mb-6 flex flex-wrap items-center gap-x-4 gap-y-1 rounded-xl border px-4 py-3 text-sm hover:bg-muted/40 {s
          .relays.quarantined > 0
          ? 'border-destructive/40 bg-destructive/10'
          : s.relays.suspected > 0
            ? 'border-amber-500/40 bg-amber-500/10'
            : ''}"
      >
        <span class="font-medium">Fronted nodes</span>
        <span>{s.relays.total} {s.relays.total === 1 ? 'relay' : 'relays'}</span>
        <span>{s.relays.published} published</span>
        {#if s.relays.rotating > 0}<span>{s.relays.rotating} rotating</span>{/if}
        {#if s.relays.suspected > 0}<span class="text-amber-700 dark:text-amber-300">
            {s.relays.suspected} suspected
          </span>{/if}
        {#if s.relays.quarantined > 0}<span class="text-destructive">
            {s.relays.quarantined} quarantined
          </span>{/if}
        {#if s.runtime.nodeVersion}<span class="ml-auto text-xs text-muted-foreground">
            actions runtime {s.runtime.nodeVersion}
          </span>{/if}
      </a>
    {/if}

    <!-- Cron liveness: a loud strip when any scheduled job is overdue past its
         cadence (the scheduler or a job may be wedged). Detail is in the card below. -->
    {#if s.cronsStale > 0}
      <div
        class="mb-6 flex items-center gap-2.5 rounded-xl border border-amber-500/40 bg-amber-500/10 px-4 py-3 text-sm text-amber-700 dark:text-amber-300"
      >
        <TriangleAlert class="size-4 shrink-0 text-amber-600 dark:text-amber-400" />
        <span>
          {s.cronsStale}
          {s.cronsStale === 1 ? 'scheduled job is' : 'scheduled jobs are'} overdue past their cadence
          - the cron system or a job may be wedged. See Scheduled jobs below.
        </span>
      </div>
    {/if}

    <div class="mb-6 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
      {@render stat('Active members', s.users.active)}
      {@render stat('Expiring (grace)', s.users.grace)}
      {@render stat('Disabled', s.users.disabled)}
      {@render stat('Active keys', s.totals.keys)}
    </div>

    <Card>
      <CardHeader>
        <CardTitle class="text-lg">
          Backends - {s.totals.healthyBackends}/{s.totals.activeBackends} healthy
        </CardTitle>
      </CardHeader>
      <CardContent>
        {#if s.backends.length === 0}
          <p class="text-sm text-muted-foreground">No backend servers registered yet.</p>
        {:else}
          <ul class="divide-y divide-border text-sm">
            {#each s.backends as b (b.slug)}
              {@const t = backendTone(b)}
              <li class="flex flex-wrap items-center gap-x-3 gap-y-1 py-2.5">
                <code class="font-mono text-foreground">{b.slug}</code>
                <span class="text-xs text-muted-foreground">{b.backend}</span>
                <span class="rounded px-1.5 py-0.5 text-[11px] font-medium {t.tone}">
                  {t.label}
                </span>
                <span class="ms-auto text-xs text-muted-foreground">
                  {b.keyCount} keys{b.lastHealthRttMs != null
                    ? ` · ${b.lastHealthRttMs}ms`
                    : ''}{b.lastHealthOkAt ? ` · ok ${formatDateTime(b.lastHealthOkAt)}` : ''}
                </span>
                {#if b.fleetStats}
                  <!-- Fleet observability (cached by the healthcheck cron). The panel
                       version surfaces contract-version drift at a glance. -->
                  <span class="w-full text-xs text-muted-foreground tabular-nums">
                    {b.fleetStats.onlineNow} online · {nodesText(b.fleetStats)} · {b.fleetStats
                      .distinctCountries} countries · {formatBytes(b.fleetStats.monthTrafficBytes)} this
                    month · v{b.fleetStats.panelVersion}
                  </span>
                {/if}
              </li>
            {/each}
          </ul>
        {/if}
      </CardContent>
    </Card>

    <!-- PoP enrollment readiness (the POP_REQUIRED flip). Enforcement rejects only
         cookie-only (unbound) sessions, so it is safe to enable once none remain. -->
    <Card class="mt-6">
      <CardHeader>
        <CardTitle class="text-lg">Session protection (proof-of-possession)</CardTitle>
      </CardHeader>
      <CardContent class="space-y-2 text-sm">
        {#if !s.pop.initialized}
          <p class="text-muted-foreground">
            Session figures are not available yet: the session counter is built by the post-deploy
            reconcile (or the daily <code class="font-mono">session-counts-reconcile</code> job). Readiness
            is reported as unknown until it has run once.
          </p>
        {:else}
          <p class="text-muted-foreground">
            {s.pop.bound}/{s.pop.activeSessions} active sessions are key-bound - a captured cookie alone
            cannot be replayed.
          </p>
        {/if}
        {#if s.pop.required}
          <div
            class="flex items-center gap-2.5 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3 py-2 text-emerald-700 dark:text-emerald-300"
          >
            <CheckCircle class="size-4 shrink-0 text-emerald-600 dark:text-emerald-400" />
            <span>Enforced - cookie-only sessions are rejected (POP_REQUIRED is on).</span>
          </div>
        {:else if !s.pop.initialized}
          <p class="text-muted-foreground">
            Cannot judge whether <code class="font-mono">POP_REQUIRED</code> is safe to enable until the
            counter exists.
          </p>
        {:else if s.pop.readyToEnable}
          <div
            class="flex items-center gap-2.5 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3 py-2 text-emerald-700 dark:text-emerald-300"
          >
            <CheckCircle class="size-4 shrink-0 text-emerald-600 dark:text-emerald-400" />
            <span>
              Safe to enable - no cookie-only sessions remain. Set <code class="font-mono">
                POP_REQUIRED=true
              </code> to enforce.
            </span>
          </div>
        {:else}
          <div
            class="flex items-center gap-2.5 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-amber-700 dark:text-amber-300"
          >
            <TriangleAlert class="size-4 shrink-0 text-amber-600 dark:text-amber-400" />
            <span>
              {s.pop.unbound} cookie-only {s.pop.unbound === 1 ? 'session' : 'sessions'} ({s.pop
                .unboundMember} member · {s.pop.unboundAdmin} admin) would be logged out if POP_REQUIRED
              were enabled. Wait for these to expire or re-login before enforcing.
            </span>
          </div>
        {/if}
        <!-- Why sessions are created cookie-only. Sessions live a fixed 30 days,
             so `unbound` only reaches zero once no browser signs in without a key:
             this is the list of browsers that would be locked out by the flip. -->
        {#if s.pop.unboundLogins && s.pop.unboundLogins.total > 0}
          <div class="rounded-lg border border-border px-3 py-2">
            <p class="text-muted-foreground">
              {s.pop.unboundLogins.total} sign-in{s.pop.unboundLogins.total === 1 ? '' : 's'} in the last
              {s.pop.unboundLogins.days} days got a cookie-only session. The browser said why:
            </p>
            <ul class="mt-1.5 space-y-0.5">
              {#each unboundRows(s.pop.unboundLogins.byReason) as r (r.reason)}
                <li class="flex gap-2 tabular-nums">
                  <span class="w-10 shrink-0 text-end font-medium">{r.count}</span>
                  <span>{UNBOUND_REASON_LABELS[r.reason] ?? r.reason}</span>
                </li>
              {/each}
            </ul>
          </div>
        {/if}
        <!-- CDN-blinding HPKE posture: PoP binds the session, but the account
             number itself only stays sealed once FS_HPKE_REQUIRED rejects
             unsealed member requests. Warn while that's off. -->
        {#if s.hpke.required}
          <p class="text-muted-foreground">
            HPKE sealing is enforced for member requests (FS_HPKE_REQUIRED is on) - the account
            number never transits in plaintext.
          </p>
        {:else if s.environment === 'production'}
          <div
            class="flex items-start gap-2.5 rounded-lg border border-destructive/50 bg-destructive/10 px-3 py-2 font-medium text-destructive"
          >
            <ShieldAlert class="mt-0.5 size-4 shrink-0" />
            <span>
              Production is in HPKE dual-mode: the account number still crosses the CDN in plaintext
              on login. Once the deployed SPA is built with the HPKE pins, set
              <code class="font-mono">FS_HPKE_REQUIRED=true</code> to reject unsealed member requests.
            </span>
          </div>
        {:else}
          <div
            class="flex items-center gap-2.5 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-amber-700 dark:text-amber-300"
          >
            <TriangleAlert class="size-4 shrink-0 text-amber-600 dark:text-amber-400" />
            <span>
              HPKE is in dual-mode: the account number still crosses the CDN in plaintext on login.
              Once the deployed SPA is built with the HPKE pins, set
              <code class="font-mono">FS_HPKE_REQUIRED=true</code> to reject unsealed member requests.
            </span>
          </div>
        {/if}
      </CardContent>
    </Card>

    <!-- FS_HPKE_ADMIN_REQUIRED: cookie-session (passkey CMS) callers must seal
         admin credential writes and reveals; fsv1_ token callers (Ansible, IaC)
         are exempt. Readiness comes from what the sealing wrapper saw the CMS do. -->
    <Card class="mt-6">
      <CardHeader>
        <CardTitle class="text-lg">Admin request sealing (HPKE)</CardTitle>
      </CardHeader>
      <CardContent class="space-y-2 text-sm">
        {#if !s.hpke.admin}
          <p class="text-muted-foreground">
            The backend does not report admin sealing yet (deploy the current backend).
          </p>
        {:else}
          {@const a = s.hpke.admin}
          <p class="text-muted-foreground">
            Last sealed admin call from the CMS: {a.lastSealedAt
              ? formatDateTime(a.lastSealedAt)
              : 'none seen'}. Last unsealed one: {a.lastUnsealedAt
              ? formatDateTime(a.lastUnsealedAt)
              : 'none seen'}. API token callers are not counted: the flag does not apply to them.
          </p>
          {#if a.required}
            <div
              class="flex items-center gap-2.5 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3 py-2 text-emerald-700 dark:text-emerald-300"
            >
              <CheckCircle class="size-4 shrink-0 text-emerald-600 dark:text-emerald-400" />
              <span>
                Enforced - the CMS must seal admin secrets (FS_HPKE_ADMIN_REQUIRED is on).
              </span>
            </div>
          {:else}
            <div
              class={s.environment === 'production'
                ? 'flex items-start gap-2.5 rounded-lg border border-destructive/50 bg-destructive/10 px-3 py-2 font-medium text-destructive'
                : 'flex items-start gap-2.5 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-amber-700 dark:text-amber-300'}
            >
              {#if s.environment === 'production'}
                <ShieldAlert class="mt-0.5 size-4 shrink-0" />
              {:else}
                <TriangleAlert class="mt-0.5 size-4 shrink-0 text-amber-600 dark:text-amber-400" />
              {/if}
              <span>
                {s.environment === 'production' ? 'Production accepts' : 'This deployment accepts'}
                unsealed admin requests: backend credentials, API tokens and billing secrets can cross
                the CDN in plaintext from the admin pages.
              </span>
            </div>
            {#if a.readyToEnable}
              <div
                class="flex items-center gap-2.5 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3 py-2 text-emerald-700 dark:text-emerald-300"
              >
                <CheckCircle class="size-4 shrink-0 text-emerald-600 dark:text-emerald-400" />
                <span>
                  Safe to enable - the CMS seals, and no unsealed admin call was seen for 7 days.
                  Set
                  <code class="font-mono">FS_HPKE_ADMIN_REQUIRED=true</code> to enforce.
                </span>
              </div>
            {:else if !a.lastSealedAt}
              <p class="text-muted-foreground">
                Cannot judge yet: no sealed admin call has been seen. Save or reveal something on an
                admin page (a server, an edge or a token) with the current web app, then check
                again.
              </p>
            {:else}
              <p class="text-muted-foreground">
                Not ready: an admin page made an unsealed call in the last 7 days. An admin on an
                older web app build (or one built without the HPKE pins) would be refused once the
                flag is on. Reload every admin tab and wait for the window to pass.
              </p>
            {/if}
          {/if}
        {/if}
      </CardContent>
    </Card>

    <!-- Scheduled-jobs liveness (W4-B4): per-cron heartbeat freshness vs cadence.
         Stamped at each job's run start, so this tracks whether the scheduler is
         firing the job - independent of the job's own success. -->
    <Card class="mt-6">
      <CardHeader>
        <CardTitle class="text-lg">
          Scheduled jobs - {s.crons.filter((c) => c.state === 'ok').length}/{s.crons.length} healthy
        </CardTitle>
      </CardHeader>
      <CardContent>
        {#if s.crons.length === 0}
          <p class="text-sm text-muted-foreground">No cron heartbeats recorded yet.</p>
        {:else}
          <ul class="grid gap-x-6 gap-y-2 sm:grid-cols-2">
            {#each cronsSorted(s.crons) as c (c.name)}
              {@const t = cronTone(c.state)}
              <li class="flex items-start gap-2 py-0.5">
                {#if c.failing}
                  <span
                    class="mt-0.5 shrink-0 rounded bg-destructive/15 px-1.5 py-0.5 text-[11px] font-medium text-destructive"
                  >
                    Failing
                  </span>
                {:else}
                  <span
                    class="mt-0.5 shrink-0 rounded px-1.5 py-0.5 text-[11px] font-medium {t.tone}"
                  >
                    {t.label}
                  </span>
                {/if}
                <div class="min-w-0">
                  <div>
                    <code class="font-mono text-xs text-foreground">{c.name}</code>
                    <span class="ms-1 text-xs text-muted-foreground">
                      every {fmtEvery(c.everyMs)}
                    </span>
                  </div>
                  <div class="text-xs text-muted-foreground">
                    {c.description} · {c.state === 'pending'
                      ? 'not yet observed'
                      : `ran ${ago(c.ageSeconds)}`}
                  </div>
                  {#if c.failing && c.lastError}
                    <div class="mt-0.5 truncate text-xs text-destructive" title={c.lastError}>
                      {c.lastError}
                    </div>
                  {/if}
                </div>
              </li>
            {/each}
          </ul>
        {/if}
      </CardContent>
    </Card>

    <p class="mt-4 text-xs text-muted-foreground">Updated {formatDateTime(s.generatedAt)}.</p>
  {/if}
</AdminLayout>
