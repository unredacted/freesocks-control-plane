/**
 * Set up FCP opens on its own after sign-in while no backend exists, once per
 * tab (docs/servers.md "Set up FCP"): the admin layout calls
 * `useSetupAutoOpen()`. Opening it (on its own or not) marks it seen for the
 * tab, so closing it never bounces the admin back. Getting started on the
 * Overview resumes it any time.
 *
 * The read is the Servers summary (the cache the Servers pages share), made
 * only while the tab has not seen the flow yet.
 */
import { createQuery } from '@tanstack/svelte-query';
import { fetchServerSummary, serverKeys } from '@client/lib/serversApi';
import { router } from '../../../../stores/router.svelte';
import { SETUP_PATH, shouldAutoOpenSetup } from './setupModel';

const SEEN_KEY = 'fcp.setup.autoOpened';

function seen(): boolean {
  try {
    return sessionStorage.getItem(SEEN_KEY) === '1';
  } catch {
    return true;
  }
}

/** This tab has shown Set up FCP: it does not open on its own again. */
export function markSetupSeen(): void {
  try {
    sessionStorage.setItem(SEEN_KEY, '1');
  } catch {
    // No storage: it never opens on its own (seen() says so too).
  }
}

/** Call once from the admin layout (signed in). */
export function useSetupAutoOpen(): void {
  const already = seen();
  const summary = createQuery(() => ({
    queryKey: serverKeys.summary,
    queryFn: fetchServerSummary,
    enabled: !already,
    staleTime: 30_000,
  }));
  $effect(() => {
    if (
      shouldAutoOpenSetup({
        pathname: router.pathname,
        seen: seen(),
        backends: summary.data ? summary.data.instances.length : null,
      })
    ) {
      markSetupSeen();
      router.navigate(SETUP_PATH, { replace: true });
    }
  });
}
