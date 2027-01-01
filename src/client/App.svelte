<script lang="ts">
  import Link from './components/Link.svelte';
  import AppHeader from './components/AppHeader.svelte';
  import HpkeAlert from './components/HpkeAlert.svelte';
  import SiteBanner from './components/SiteBanner.svelte';
  import FooterRepoLink from './components/FooterRepoLink.svelte';
  import FooterDonateLink from './components/FooterDonateLink.svelte';
  import SiteFooter from './components/SiteFooter.svelte';
  import HpkeVerifyModal from './components/HpkeVerifyModal.svelte';
  import { hpkeSession } from './lib/hpke-status.svelte';
  import PopWarm from './components/PopWarm.svelte';
  import ThemeSync from './components/ThemeSync.svelte';
  import PageviewBeacon from './components/PageviewBeacon.svelte';
  import { Toaster } from '@client/components/ui/sonner';
  import { ModeWatcher } from 'mode-watcher';
  import ErrorBoundary from './components/ErrorBoundary.svelte';
  import Home from './routes/Home.svelte';
  import GetAccount from './routes/GetAccount.svelte';
  import Account from './routes/Account.svelte';
  import Login from './routes/Login.svelte';
  import Status from './routes/Status.svelte';
  import Donate from './routes/Donate.svelte';
  // The whole admin CMS is lazy-loaded (P1-18): public visitors never download it.
  const AdminRouter = () => import('./routes/admin/AdminRouter.svelte');
  import { router } from './stores/router.svelte';
  import { captureReferralParam } from './lib/referral';
  import { QueryClientProvider } from '@tanstack/svelte-query';
  import { SvelteQueryDevtools } from '@tanstack/svelte-query-devtools';
  import { queryClient } from './lib/query-client';
  import { t, getLocale } from './lib/i18n/index.svelte';
  import { dirForLocale } from './lib/i18n/locales';
  import { fade } from 'svelte/transition';

  let onAdminRoute = $derived(router.pathname.startsWith('/admin'));
  // The home page lays out its own full-width bands, so <main> drops the
  // padding there; the other member pages share the site-wrap column.
  const isHome = $derived(router.pathname === '/');

  // Referral-link capture (?ref=FSR-… on any route → localStorage, then strip
  // the param). Runs once on mount; GetAccount submits it at account creation.
  captureReferralParam();

  // Toasts originate from the leading edge: top-right for LTR, top-left for RTL.
  let dir = $derived(dirForLocale(getLocale()));
  let toasterPosition = $derived(dir === 'rtl' ? ('top-left' as const) : ('top-right' as const));

  // PoP boot-warm lives in <PopWarm/> inside the provider below - it calls
  // meQuery(), which reads the query client from context at init, so it CANNOT
  // run from this script (App addresses the provider; its script runs before the
  // provider child mounts).

  // DevTools only in development; in production it's tree-shaken away.
  const isDev = import.meta.env.DEV;

  // Compile-time gate (Vite inlines it) so a dark build tree-shakes the verify
  // modal and never pulls the hpke chunk through it.
  const HPKE_ENABLED =
    !!import.meta.env.VITE_FS_SERVER_HPKE_PK && !!import.meta.env.VITE_FS_SERVER_HPKE_KID;

  // Per-route document titles (localized, reactive to locale changes) so
  // history entries, tabs, and deep links are tellable apart. Admin stays a
  // plain English label (the CMS is deliberately uncatalogued).
  $effect(() => {
    const path = router.pathname;
    let title = 'FreeSocks';
    if (path === '/get-account') title = `${t('nav.getAccount')} · FreeSocks`;
    else if (path === '/account') title = `${t('nav.account')} · FreeSocks`;
    else if (path === '/login') title = `${t('nav.signIn')} · FreeSocks`;
    else if (path === '/status') title = `${t('status.title')} · FreeSocks`;
    else if (path === '/donate') title = `${t('donate.pageTitle')} · FreeSocks`;
    else if (path.startsWith('/admin')) title = 'Admin · FreeSocks';
    else if (path !== '/') title = `${t('app.notFound')} · FreeSocks`;
    document.title = title;
  });

  // a11y: on a client-side route change, move focus to the main region so
  // keyboard + screen-reader users land in the new content (a SPA navigation
  // otherwise leaves focus on the clicked link and announces nothing). Skipped
  // on first paint (the page load already focuses the document).
  let mainEl = $state<HTMLElement | null>(null);
  let firstRoute = true;
  $effect(() => {
    void router.pathname;
    if (firstRoute) {
      firstRoute = false;
      return;
    }
    mainEl?.focus();
  });
</script>

<!--
  ModeWatcher syncs the `dark` class on <html> with the user's preference
  (light/dark/system) and persists to localStorage. Toaster is the global
  Sonner outlet: anywhere in the tree can call `toast.success(...)` and
  it'll appear here. QueryClientProvider provides the cache to every
  createQuery/createMutation in the tree.
-->
<ModeWatcher defaultMode="dark" />
<Toaster richColors position={toasterPosition} {dir} containerAriaLabel={t('app.notifications')} />

<QueryClientProvider client={queryClient}>
  <PopWarm />
  <ThemeSync />
  <PageviewBeacon />
  <ErrorBoundary>
    <div class="min-h-screen flex flex-col overflow-x-clip">
      <!-- a11y: first focusable element, lets keyboard users jump the header. -->
      <a
        href="#main"
        class="sr-only focus:not-sr-only focus:fixed focus:start-4 focus:top-4 focus:z-50 focus:rounded-md focus:bg-background focus:px-4 focus:py-2 focus:text-sm focus:font-medium focus:shadow focus:outline-none focus:ring-2 focus:ring-ring"
      >
        {t('app.skipToContent')}
      </a>
      <!-- HPKE attestation-failure escalation: a loud bar shown ONLY when the live
           key check fails (the quiet steady-state signal is the <HpkeBadge/> in the
           header / admin sidebar). Above the route chrome, outside the {#key} remount
           wrapper so it doesn't re-fade on navigation; covers member + admin. -->
      <HpkeAlert />
      {#if HPKE_ENABLED}
        <HpkeVerifyModal bind:open={hpkeSession.verifyOpen} />
      {/if}
      <!-- Admin-configurable announcement bar. Member-facing only (the CMS has its
           own chrome); an end-user broadcast has no place inside the admin UI. -->
      {#if !onAdminRoute}
        <SiteBanner />
        <AppHeader />
      {/if}

      <main
        bind:this={mainEl}
        id="main"
        tabindex="-1"
        class={isHome
          ? 'flex-1 outline-none'
          : onAdminRoute
            ? 'flex-1 container mx-auto px-4 py-8 outline-none'
            : 'flex-1 site-wrap py-10 outline-none md:py-12'}
      >
        <!--
          Keying the wrapper by pathname forces a remount when the route
          changes, which lets the in/out fade transitions actually fire. The
          `prefers-reduced-motion` media query in globals.css clamps the
          duration for users who've opted out of motion.
        -->
        {#key router.pathname}
          <div in:fade={{ duration: 180 }}>
            {#if router.pathname === '/'}
              <Home />
            {:else if router.pathname === '/get-account'}
              <GetAccount />
            {:else if router.pathname === '/account'}
              <Account />
            {:else if router.pathname === '/login'}
              <Login />
            {:else if router.pathname === '/status'}
              <Status />
            {:else if router.pathname === '/donate'}
              <Donate />
            {:else if onAdminRoute}
              {#await AdminRouter() then mod}
                {@const Admin = mod.default}
                <Admin />
              {:catch}
                <!-- The lazy admin chunk failed to load (flaky network / stale
                     cache) - without this branch the page is silently blank. -->
                <div class="text-center py-16 space-y-3">
                  <h1 class="text-xl font-display font-bold">{t('app.adminLoadFailedTitle')}</h1>
                  <p class="text-sm text-muted-foreground">
                    {t('app.adminLoadFailedBody')}
                  </p>
                  <button
                    type="button"
                    class="text-primary underline"
                    onclick={() => window.location.reload()}
                  >
                    {t('common.reload')}
                  </button>
                </div>
              {/await}
            {:else}
              <div class="text-center py-16">
                <h1 class="text-3xl font-display font-bold mb-2">{t('app.notFound')}</h1>
                <Link href="/" class="text-primary underline">{t('app.goHome')}</Link>
              </div>
            {/if}
          </div>
        {/key}
      </main>

      {#if onAdminRoute}
        <footer class="border-t border-border mt-12">
          <div
            class="container mx-auto px-4 py-8 flex flex-col md:flex-row gap-4 items-center justify-between text-sm text-muted-foreground"
          >
            <p>
              {t('footer.operatedPrefix')}{' '}
              <a
                class="underline hover:text-foreground"
                href="https://unredacted.org"
                target="_blank"
                rel="noopener noreferrer"
              >
                Unredacted
              </a>{t('footer.operatedSuffix')}
            </p>
            <nav class="flex flex-wrap items-center gap-4 text-xs">
              <!-- In-app donate route (never the external nonprofit donate page -
                   in-app gifts are the ones that fund the bandwidth pool). -->
              <FooterDonateLink />
              <FooterRepoLink />
            </nav>
          </div>
        </footer>
      {:else}
        <!-- The home page ends on its own full-width section, so only the other
             pages need a gap above the footer. -->
        <SiteFooter class={isHome ? '' : 'mt-12'} />
      {/if}
    </div>
  </ErrorBoundary>

  {#if isDev}
    <SvelteQueryDevtools initialIsOpen={false} buttonPosition="bottom-right" />
  {/if}
</QueryClientProvider>
