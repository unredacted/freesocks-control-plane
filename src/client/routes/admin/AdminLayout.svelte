<script lang="ts" module>
  /**
   * Nav-group open state, MODULE-scoped on purpose: App.svelte wraps the route in
   * `{#key router.pathname}`, so this layout is torn down and rebuilt on every
   * navigation. Component-local state would reset each click, discarding the
   * admin's manual open/close. Keyed by group name; `undefined` = never toggled,
   * so the route decides.
   */
  const groupOpen = $state<Record<string, boolean | undefined>>({});
</script>

<script lang="ts">
  import { z } from 'zod';
  import Link from '../../components/Link.svelte';
  import HpkeBadge from '../../components/HpkeBadge.svelte';
  import { router } from '../../stores/router.svelte';
  import { cn } from '../../lib/utils';
  import { apiClient } from '../../lib/api';
  import { clearSessionKey } from '../../lib/pop';
  import LayoutDashboard from '@lucide/svelte/icons/layout-dashboard';
  import ListTree from '@lucide/svelte/icons/list-tree';
  import Palette from '@lucide/svelte/icons/palette';
  import Layers from '@lucide/svelte/icons/layers';
  import UsersIcon from '@lucide/svelte/icons/users';
  import KeyIcon from '@lucide/svelte/icons/key';
  import History from '@lucide/svelte/icons/history';
  import Menu from '@lucide/svelte/icons/menu';
  import X from '@lucide/svelte/icons/x';
  import Server from '@lucide/svelte/icons/server';
  import Settings from '@lucide/svelte/icons/settings';
  import Gauge from '@lucide/svelte/icons/gauge';
  import Radar from '@lucide/svelte/icons/radar';
  import Ticket from '@lucide/svelte/icons/ticket';
  import CreditCard from '@lucide/svelte/icons/credit-card';
  import ShieldCheck from '@lucide/svelte/icons/shield-check';
  import Cloud from '@lucide/svelte/icons/cloud';
  import Smartphone from '@lucide/svelte/icons/smartphone';
  import GitBranch from '@lucide/svelte/icons/git-branch';
  import HeartPulse from '@lucide/svelte/icons/heart-pulse';
  import LogOut from '@lucide/svelte/icons/log-out';
  import ChevronDown from '@lucide/svelte/icons/chevron-down';
  import type { LucideIcon } from '@lucide/svelte';
  import * as Collapsible from '@client/components/ui/collapsible';
  import { adminStatusQuery } from '../../lib/queries';
  import { useSetupAutoOpen } from './servers/setup/setupAutoOpen.svelte';

  interface Props {
    /** Sections with their own navigation can use the full content width. */
    toolbar?: import('svelte').Snippet;
    children?: import('svelte').Snippet;
  }
  let { children, toolbar }: Props = $props();

  // Test tools this deployment accepts (never production): said on every page
  // while on. The status query is already running for the router's PoP probe.
  // Set up FCP opens on its own after sign-in while no backend exists (once per tab).
  useSetupAutoOpen();
  const status = adminStatusQuery();
  const blockSimulatorOn = $derived(status.data?.testTools.blockSimulator === true);

  let signingOut = $state(false);
  // Mirror the member logout (Account.svelte): the local clear + redirect must
  // run even if the network POST fails, so a flaky connection can't strand the
  // admin in a half-signed-out state. Clears the admin PoP key too, so the next
  // sign-in binds a fresh one. Lands on /admin, which shows the sign-in form.
  async function signOut() {
    signingOut = true;
    try {
      await apiClient.post('/api/admin/auth/logout', {}, z.object({ ok: z.boolean() }));
    } catch {
      /* best-effort server-side revoke; the cookie clears on redirect regardless */
    } finally {
      await clearSessionKey('admin').catch(() => {});
      window.location.href = '/admin';
    }
  }

  // Nav items are either a leaf link ({ to, label, icon }) or a collapsible group
  // ({ group, icon, children: [...] }). Everything that configures the fleet
  // lives under one "Servers" group of four leaves: Servers (its own tab bar:
  // Nodes, Edges, Countries, Backends, Mode pools, Edge providers, Advanced),
  // Connection modes, Storage mirrors and the status page; the router is
  // unaffected (children keep their flat paths). A leaf is active on its own
  // path, on any sub-path, and on the sub-paths of `also` (`/admin/edges/providers/<id>`
  // keeps Servers lit); `exact` opts out for a leaf whose path is a prefix of a sibling.
  type NavLeaf = {
    to: string;
    label: string;
    icon: LucideIcon;
    exact?: boolean;
    also?: string[];
  };
  type NavGroup = { group: string; icon: LucideIcon; children: NavLeaf[] };
  const NAV: (NavLeaf | NavGroup)[] = [
    { to: '/admin/dashboard', label: 'Dashboard', icon: LayoutDashboard },
    { to: '/admin/tiers', label: 'Tiers', icon: Layers },
    { to: '/admin/users', label: 'Users', icon: UsersIcon },
    { to: '/admin/admins', label: 'Admins', icon: ShieldCheck },
    { to: '/admin/tokens', label: 'API tokens', icon: KeyIcon },
    {
      group: 'Servers',
      icon: Server,
      children: [
        // One leaf for every Servers page (one tab bar, ServersNav): any
        // `/admin/servers/*` path keeps this leaf lit.
        { to: '/admin/servers', label: 'Servers', icon: ListTree },
        { to: '/admin/connection-modes', label: 'Connection modes', icon: GitBranch },
        { to: '/admin/storage', label: 'Storage mirrors', icon: Cloud },
        { to: '/admin/status', label: 'Status page', icon: HeartPulse },
      ],
    },
    { to: '/admin/clients', label: 'Client apps', icon: Smartphone },
    { to: '/admin/membership-codes', label: 'Membership codes', icon: Ticket },
    { to: '/admin/billing', label: 'Billing', icon: CreditCard },
    { to: '/admin/rate-limits', label: 'Rate limits', icon: Gauge },
    { to: '/admin/telemetry', label: 'User reports', icon: Radar },
    { to: '/admin/audit', label: 'Audit log', icon: History },
    { to: '/admin/settings', label: 'Settings', icon: Settings },
    { to: '/admin/theme', label: 'Theme', icon: Palette },
  ];

  let mobileOpen = $state(false);
  let menuTrigger: HTMLButtonElement;
  const menuId = $props.id();

  /** Is the active route one of this group's children? Derived from the group's OWN
   *  children — a second hand-maintained path list drifted once already (it omitted
   *  /admin/connection-modes, so that page rendered the group collapsed). */
  const under = (path: string) =>
    router.pathname === path || router.pathname.startsWith(`${path}/`);
  const leafActive = (leaf: NavLeaf) =>
    router.pathname === leaf.to ||
    (!leaf.exact && router.pathname.startsWith(`${leaf.to}/`)) ||
    (leaf.also ?? []).some(under);
  const isActive = (leaf: NavLeaf) => leafActive(leaf);
  const holdsActiveRoute = (item: NavGroup) => item.children.some(isActive);

  /** Open when the admin has toggled it, else whenever the active route lives in it
   *  (initial deep-link + navigating in). */
  const isOpen = (item: NavGroup) => groupOpen[item.group] ?? holdsActiveRoute(item);

  // Entering a group's page opens it, so the active item is never hidden inside a
  // collapsed section. Closing it by hand sticks until the next navigation into
  // one of its pages (the module-scoped store survives the route remount).
  $effect(() => {
    for (const item of NAV) {
      if ('children' in item && holdsActiveRoute(item)) groupOpen[item.group] = true;
    }
  });
</script>

<svelte:window
  onkeydown={(event) => {
    if (toolbar && mobileOpen && event.key === 'Escape' && !event.defaultPrevented) {
      mobileOpen = false;
      menuTrigger.focus();
    }
  }}
/>

<div class={cn('min-h-[80vh]', !toolbar && 'md:grid md:grid-cols-[220px_1fr] md:gap-10')}>
  <div
    class={toolbar
      ? '-mt-5 mb-2 flex flex-wrap items-center gap-1 max-[360px]:gap-0 max-[360px]:-me-2 sm:-mt-3 sm:gap-3 sm:mb-3'
      : 'md:hidden flex items-center justify-between border-b border-border pb-3 mb-4'}
  >
    <div class="flex items-center gap-2">
      <Link
        href="/"
        class={cn(
          'font-display text-xl font-bold tracking-tight',
          toolbar && 'max-sm:text-base max-[360px]:text-sm',
        )}
      >
        FreeSocks
      </Link>
      {#if !toolbar}<HpkeBadge context="admin" />{/if}
    </div>
    {#if toolbar}{@render toolbar()}{/if}
    <button
      bind:this={menuTrigger}
      aria-controls={menuId}
      type="button"
      aria-label={mobileOpen ? 'Close menu' : 'Open menu'}
      aria-expanded={mobileOpen}
      class={cn(
        'inline-flex items-center justify-center rounded-md text-muted-foreground hover:bg-accent transition-colors',
        toolbar ? 'size-11' : 'size-9 border border-border',
      )}
      onclick={() => (mobileOpen = !mobileOpen)}
    >
      {#if mobileOpen}
        <X class="size-4" />
      {:else}
        <Menu class="size-4" />
      {/if}
    </button>
  </div>

  <aside
    id={menuId}
    class={cn(
      !toolbar && 'md:block md:border-r md:border-border md:pr-6',
      mobileOpen ? 'block mb-6 pb-3 border-b border-border' : 'hidden',
    )}
  >
    {#if toolbar}
      <div class="mb-2"><HpkeBadge context="admin" /></div>
    {:else}
      <Link
        href="/"
        class="hidden md:flex md:items-center md:gap-2 font-display text-xl font-bold tracking-tight mb-4"
      >
        FreeSocks
        <span
          class="text-[10px] uppercase tracking-wider text-muted-foreground font-semibold rounded bg-secondary px-1.5 py-0.5"
        >
          Admin
        </span>
      </Link>
      <div class="mb-8 hidden md:block">
        <HpkeBadge context="admin" />
      </div>
    {/if}
    <nav
      class={toolbar
        ? 'grid grid-cols-1 items-start gap-1 sm:grid-cols-3 lg:grid-cols-4 max-sm:[&_a]:min-h-11 max-sm:[&_button]:min-h-11'
        : 'space-y-0.5'}
    >
      {#each NAV as item, i (i)}
        {#if 'children' in item}
          <Collapsible.Root
            bind:open={() => isOpen(item), (open) => (groupOpen[item.group] = open)}
          >
            <Collapsible.Trigger
              class={cn(
                'group flex w-full items-center gap-2.5 px-3 py-2 rounded-md text-sm transition-colors',
                holdsActiveRoute(item)
                  ? 'text-foreground font-medium'
                  : 'text-muted-foreground hover:bg-accent/50 hover:text-foreground',
              )}
            >
              <item.icon class="size-4 shrink-0" />
              {item.group}
              <ChevronDown
                class="size-4 ms-auto shrink-0 transition-transform group-data-[state=open]:rotate-180"
              />
            </Collapsible.Trigger>
            <Collapsible.Content class="mt-0.5 ms-3 space-y-0.5 border-s border-border ps-2">
              {#each item.children as child (child.to)}
                {@const active = isActive(child)}
                <Link
                  href={child.to}
                  onclick={() => (mobileOpen = false)}
                  aria-current={active ? 'page' : undefined}
                  class={cn(
                    'flex items-center gap-2.5 px-3 py-2 rounded-md text-sm transition-colors',
                    active
                      ? 'bg-accent text-accent-foreground font-medium'
                      : 'text-muted-foreground hover:bg-accent/50 hover:text-foreground',
                  )}
                >
                  <child.icon class="size-4 shrink-0" />
                  {child.label}
                </Link>
              {/each}
            </Collapsible.Content>
          </Collapsible.Root>
        {:else}
          {@const active = isActive(item)}
          <Link
            href={item.to}
            onclick={() => (mobileOpen = false)}
            aria-current={active ? 'page' : undefined}
            class={cn(
              'flex items-center gap-2.5 px-3 py-2 rounded-md text-sm transition-colors',
              active
                ? 'bg-accent text-accent-foreground font-medium'
                : 'text-muted-foreground hover:bg-accent/50 hover:text-foreground',
            )}
          >
            <item.icon class="size-4 shrink-0" />
            {item.label}
          </Link>
        {/if}
      {/each}
    </nav>
    <div class="mt-2 border-t border-border pt-2">
      <button
        type="button"
        onclick={signOut}
        disabled={signingOut}
        class="flex w-full items-center gap-2.5 rounded-md px-3 py-2 text-sm text-muted-foreground transition-colors hover:bg-accent/50 hover:text-foreground disabled:opacity-60"
      >
        <LogOut class="size-4 shrink-0" />
        {signingOut ? 'Signing out…' : 'Sign out'}
      </button>
    </div>
  </aside>
  <!-- min-w-0: a grid item defaults to min-width:auto, so one long unbreakable
       value (a test link, an address) would widen the whole content column. -->
  <section class="min-w-0">
    {#if blockSimulatorOn}
      <p
        class={cn(
          'rounded-md border border-amber-500/50 bg-amber-500/10 px-3',
          toolbar ? 'mb-3 py-1.5 text-[13px]' : 'mb-4 py-2 text-sm',
        )}
        role="status"
      >
        Block simulator is on. This deployment accepts test block evidence.
      </p>
    {/if}
    {#if children}{@render children()}{/if}
  </section>
</div>

<!-- Chart theming shared by every admin page (Telemetry, Billing, future
     charts): the LayerChart surface mapping + the validated categorical
     palette. Lives on the layout so each chart page doesn't re-declare it. -->
<style>
  /* LayerChart surface mapping (tooltips portal to <body>, so :root scope) +
     the validated 8-slot categorical palette: the SAME hues re-stepped for the
     dark surface, not an automatic flip. Ships only with the lazy admin chunk;
     defining the variables globally after load is harmless (nothing outside
     the charts reads --viz-*). Reason → slot assignment lives in
     lib/telemetryViz.ts and is FIXED (color follows the entity). */
  :global(.lc-root-container),
  :global(.lc-tooltip-root) {
    --color-primary: var(--primary);
    --color-surface-100: var(--card);
    --color-surface-200: var(--muted);
    --color-surface-content: var(--card-foreground);
  }
  :global(:root) {
    --viz-s1: #2a78d6;
    --viz-s2: #eb6834;
    --viz-s3: #1baf7a;
    --viz-s4: #eda100;
    --viz-s5: #e87ba4;
    --viz-s6: #008300;
    --viz-s7: #4a3aa7;
    --viz-s8: #e34948;
  }
  :global(.dark) {
    --viz-s1: #3987e5;
    --viz-s2: #d95926;
    --viz-s3: #199e70;
    --viz-s4: #c98500;
    --viz-s5: #d55181;
    --viz-s6: #008300;
    --viz-s7: #9085e9;
    --viz-s8: #e66767;
  }
</style>
