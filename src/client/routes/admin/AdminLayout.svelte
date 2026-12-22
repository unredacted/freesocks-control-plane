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
  import type { Snippet } from 'svelte';
  import { MediaQuery } from 'svelte/reactivity';
  import * as Sheet from '@client/components/ui/sheet';
  import AdminNavLink from './AdminNavLink.svelte';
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
  import HandHeart from '@lucide/svelte/icons/hand-heart';
  import LogOut from '@lucide/svelte/icons/log-out';
  import ChevronDown from '@lucide/svelte/icons/chevron-down';
  import type { LucideIcon } from '@lucide/svelte';
  import * as Collapsible from '@client/components/ui/collapsible';
  import { adminStatusQuery } from '../../lib/queries';
  import LayoutGrid from '@lucide/svelte/icons/layout-grid';
  import Globe from '@lucide/svelte/icons/globe';
  import GlobeLock from '@lucide/svelte/icons/globe-lock';
  import Database from '@lucide/svelte/icons/database';
  import { useSetupAutoOpen } from './servers/setup/setupAutoOpen.svelte';
  import { edgesPaths } from './edges/lib/routes';
  import {
    SERVERS_ROOT,
    resolveSectionRoute,
    serversPaths,
    tabOf,
    type ServersTab,
  } from './servers/lib/routes';

  interface Props {
    toolbar?: Snippet;
    /**
     * The Servers group's Nodes link while a Servers page is open: it keeps the
     * backend the URL names, or goes back to the results a node was opened from.
     */
    nodesLink?: { href: string; onclick?: (event: MouseEvent) => void };
    children?: Snippet;
  }
  let { children, toolbar, nodesLink }: Props = $props();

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

  /** `tab`: a Servers page, lit by `tabOf` (a node page lights Nodes, and so on). */
  type NavLeaf = { to: string; label: string; icon: LucideIcon; tab?: ServersTab };
  type NavGroup = { group: string; icon: LucideIcon; children: NavLeaf[] };
  // The Servers group, in SERVERS_TABS order (the layout and section tests pin it).
  const serversGroup: NavGroup = $derived({
    group: 'Servers',
    icon: ListTree,
    children: [
      { tab: 'overview', to: serversPaths.overview(), label: 'Overview', icon: LayoutGrid },
      { tab: 'nodes', to: nodesLink?.href ?? serversPaths.nodes(), label: 'Nodes', icon: Server },
      { tab: 'countries', to: edgesPaths.countries(), label: 'Countries', icon: Globe },
      { tab: 'snis', to: edgesPaths.names(), label: 'SNIs', icon: GlobeLock },
      { tab: 'providers', to: edgesPaths.providers(), label: 'Providers', icon: Cloud },
      { tab: 'settings', to: edgesPaths.settings(), label: 'Settings', icon: Settings },
      { tab: 'backends', to: serversPaths.backends(), label: 'Backends', icon: Database },
    ],
  });
  const otherGroups: NavGroup[] = [
    {
      group: 'Services',
      icon: Server,
      children: [
        { to: '/admin/connection-modes', label: 'Connection modes', icon: GitBranch },
        { to: '/admin/storage', label: 'Storage mirrors', icon: Cloud },
        { to: '/admin/config-donations', label: 'Config donations', icon: HandHeart },
        { to: '/admin/status', label: 'Status page', icon: HeartPulse },
        { to: '/admin/clients', label: 'Client apps', icon: Smartphone },
      ],
    },
    {
      group: 'Membership',
      icon: UsersIcon,
      children: [
        { to: '/admin/users', label: 'Users', icon: UsersIcon },
        { to: '/admin/tiers', label: 'Tiers', icon: Layers },
        { to: '/admin/membership-codes', label: 'Membership codes', icon: Ticket },
        { to: '/admin/billing', label: 'Billing', icon: CreditCard },
      ],
    },
    {
      group: 'System',
      icon: Settings,
      children: [
        { to: '/admin/admins', label: 'Admins', icon: ShieldCheck },
        { to: '/admin/tokens', label: 'API tokens', icon: KeyIcon },
        { to: '/admin/rate-limits', label: 'Rate limits', icon: Gauge },
        { to: '/admin/telemetry', label: 'User reports', icon: Radar },
        { to: '/admin/audit', label: 'Audit log', icon: History },
        { to: '/admin/settings', label: 'Admin settings', icon: Settings },
        { to: '/admin/theme', label: 'Theme', icon: Palette },
      ],
    },
  ];
  const groups = $derived([serversGroup, ...otherGroups]);

  const desktop = new MediaQuery('min-width: 64rem');
  let mobileOpen = $state(false);
  let content: HTMLElement;
  const active = (path: string) =>
    router.pathname === path || router.pathname.startsWith(`${path}/`);
  const serversTab = $derived(
    active(SERVERS_ROOT) ? tabOf(resolveSectionRoute(router.pathname)) : undefined,
  );
  const leafActive = (leaf: NavLeaf) => (leaf.tab ? serversTab === leaf.tab : active(leaf.to));
  const holdsActiveRoute = (item: NavGroup) => item.children.some(leafActive);
  const isOpen = (item: NavGroup) =>
    groupOpen[item.group] ?? (holdsActiveRoute(item) || desktop.current);

  // Path changes remount the layout. Reopen the group containing the new page.
  $effect(() => {
    for (const item of groups) {
      if (holdsActiveRoute(item)) groupOpen[item.group] = true;
    }
  });
  $effect(() => {
    if (desktop.current) mobileOpen = false;
  });

  function closeMenu(event: MouseEvent) {
    if (!event.metaKey && !event.ctrlKey && !event.shiftKey && !event.altKey && event.button === 0)
      mobileOpen = false;
  }

  // On short screens reveal the current link inside the navigation scroller.
  // Scrolling the document here would interfere with Back and row restoration.
  function revealCurrent(menu: HTMLElement) {
    const frame = requestAnimationFrame(() => {
      const link = menu.querySelector('a[aria-current="page"]');
      if (!link) return;
      const below = link.getBoundingClientRect().bottom - menu.getBoundingClientRect().bottom;
      if (below > 0) menu.scrollTop += below + 8;
    });
    return { destroy: () => cancelAnimationFrame(frame) };
  }
</script>

{#snippet brand()}
  <Link
    href="/"
    onclick={closeMenu}
    class="inline-flex items-center gap-2 font-display text-xl font-bold tracking-tight"
  >
    FreeSocks
    <span
      class="rounded bg-secondary px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wider text-muted-foreground"
    >
      Admin
    </span>
  </Link>
{/snippet}

{#snippet navigation()}
  <nav aria-label="Admin" class="space-y-0.5">
    <AdminNavLink
      href="/admin/dashboard"
      label="Dashboard"
      icon={LayoutDashboard}
      active={active('/admin/dashboard')}
      onclick={closeMenu}
    />
    {#each groups as item (item.group)}
      <Collapsible.Root bind:open={() => isOpen(item), (open) => (groupOpen[item.group] = open)}>
        <Collapsible.Trigger
          class={cn(
            'group flex min-h-11 w-full items-center gap-2 rounded-md px-2 py-1.5 text-sm transition-colors hover:bg-accent hover:text-foreground focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring lg:min-h-9',
            holdsActiveRoute(item) ? 'text-foreground font-medium' : 'text-muted-foreground',
          )}
        >
          <item.icon class="size-4 shrink-0" aria-hidden="true" />
          {item.group}
          <ChevronDown
            class="size-4 ms-auto shrink-0 transition-transform group-data-[state=open]:rotate-180"
            aria-hidden="true"
          />
        </Collapsible.Trigger>
        <Collapsible.Content class="ms-2 space-y-0.5 border-s border-border ps-1 lg:[&_a]:min-h-8">
          {#each item.children as child (child.to)}
            <AdminNavLink
              href={child.to}
              label={child.label}
              icon={child.icon}
              active={leafActive(child)}
              onclick={(event) => {
                closeMenu(event);
                if (child.tab === 'nodes') nodesLink?.onclick?.(event);
              }}
            />
          {/each}
        </Collapsible.Content>
      </Collapsible.Root>
    {/each}
  </nav>
  <div class="mt-3 border-t border-border pt-2">
    <button
      type="button"
      onclick={signOut}
      disabled={signingOut}
      class="flex min-h-11 w-full items-center gap-2 rounded-md px-2 py-1.5 text-sm text-muted-foreground transition-colors hover:bg-accent hover:text-foreground disabled:opacity-60 lg:min-h-9"
    >
      <LogOut class="size-4 shrink-0" aria-hidden="true" />
      {signingOut ? 'Signing out…' : 'Sign out'}
    </button>
  </div>
{/snippet}

<div class="min-h-[80vh] lg:grid lg:grid-cols-[220px_minmax(0,1fr)] lg:gap-10">
  {#if desktop.current}
    <aside class="min-w-0 border-e border-border">
      <button
        type="button"
        class="sr-only focus:not-sr-only focus:fixed focus:start-4 focus:top-4 focus:z-50 focus:rounded-md focus:bg-background focus:px-4 focus:py-2 focus:ring-2 focus:ring-ring"
        onclick={() => content.focus()}
      >
        Skip navigation
      </button>
      <div
        use:revealCurrent
        class="sticky top-4 max-h-[calc(100dvh-3rem)] overflow-y-auto overscroll-contain pe-3"
      >
        <div class="mb-4 space-y-2 px-2">
          {@render brand()}
          <div><HpkeBadge context="admin" /></div>
        </div>
        {@render navigation()}
      </div>
    </aside>
  {/if}

  <section class="min-w-0 outline-none" tabindex="-1" bind:this={content}>
    {#if toolbar || !desktop.current}
      <div
        class={cn(
          'mb-3 flex items-center gap-3',
          toolbar
            ? '-mt-6 sm:-mt-4 lg:-mt-3 max-lg:sticky max-lg:top-0 max-lg:z-30 max-lg:-mx-4 max-lg:bg-background max-lg:px-4 max-lg:py-1'
            : 'justify-between border-b border-border pb-3',
        )}
      >
        {#if !desktop.current}
          <Sheet.Root bind:open={mobileOpen}>
            <Sheet.Trigger
              class="inline-flex min-h-11 shrink-0 items-center gap-2 rounded-md border border-border bg-popover px-3 text-sm font-medium hover:bg-accent focus-visible:ring-2 focus-visible:ring-ring"
              aria-label="Menu for admin"
            >
              <Menu class="size-4" aria-hidden="true" /> Menu
            </Sheet.Trigger>
            <Sheet.Content side="left" showCloseButton={false} class="w-[min(20rem,92vw)] gap-0">
              <div class="flex items-center justify-between border-b border-border py-2 ps-5 pe-2">
                <Sheet.Title>Admin menu</Sheet.Title>
                <Sheet.Close
                  class="inline-flex size-11 items-center justify-center rounded-md hover:bg-accent focus-visible:ring-2 focus-visible:ring-ring"
                  aria-label="Close menu"
                >
                  <X class="size-5" aria-hidden="true" />
                </Sheet.Close>
              </div>
              <div use:revealCurrent class="min-h-0 overflow-y-auto overscroll-contain p-3">
                {@render navigation()}
                {#if toolbar}
                  <!-- The top bar takes the brand's place in the page header. -->
                  <div class="mt-4 flex flex-wrap items-center justify-between gap-2 px-2">
                    {@render brand()}
                    <HpkeBadge context="admin" />
                  </div>
                {/if}
              </div>
            </Sheet.Content>
          </Sheet.Root>
        {/if}
        {#if toolbar}
          {@render toolbar()}
        {:else}
          <div class="flex flex-wrap items-center justify-end gap-2">
            {@render brand()}
            <HpkeBadge context="admin" />
          </div>
        {/if}
      </div>
    {/if}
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
