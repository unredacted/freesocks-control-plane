/**
 * Connecting a backend, shared by Add a backend on Nodes
 * (../components/AddBackendDialog.svelte) and Set up FCP's first step
 * (../setup/ConnectStep.svelte): test the connection, add it to FCP, then read
 * its nodes once (a Remnawave panel only). The form's own logic lives in
 * ./backendForm.ts; this holds what the requests did, as runes.
 *
 * `reset()` starts over (a dialog opened again). Each reset starts a new
 * session: a request still in flight from an earlier one finishes (the backend
 * is added, the caches refresh) without writing into the new state.
 */
import type { QueryClient } from '@tanstack/svelte-query';
import { apiClient } from '@client/lib/api';
import { apiErrorMessage } from '@client/lib/errors';
import { queryKeys } from '@client/lib/queries';
import { invalidateServers, refreshServer, serverKeys } from '@client/lib/serversApi';
import { BackendServerAdmin } from '../../../../../shared/contracts/admin';
import type { AddBackendState } from './addBackendWords';
import { TestResponse, backendPayload, testBody, type BackendFormValues } from './backendForm';

export class BackendConnector {
  test = $state<AddBackendState['test']>({ phase: 'idle' });
  added = $state<AddBackendState['added']>('no');
  read = $state<AddBackendState['read']>({ phase: 'idle' });
  /** The backend once added. */
  saved = $state<{ slug: string; name: string } | null>(null);
  /** Why the add was refused, in words. */
  problem = $state<string | null>(null);
  #session = 0;
  #qc: QueryClient;

  constructor(qc: QueryClient) {
    this.#qc = qc;
  }

  reset() {
    this.#session += 1;
    this.test = { phase: 'idle' };
    this.added = 'no';
    this.read = { phase: 'idle' };
    this.saved = null;
    this.problem = null;
  }

  /** Anything typed in the connection fields: the last test no longer holds. */
  untest() {
    if (!this.saved) this.test = { phase: 'idle' };
  }

  async runTest(values: BackendFormValues): Promise<boolean> {
    const body = testBody(values);
    if ('error' in body) {
      this.test = { phase: 'failed', error: body.error as string };
      return false;
    }
    const mine = this.#session;
    this.test = { phase: 'running' };
    try {
      const r = await apiClient.post(
        '/api/v1/admin/backend-servers/test-connection',
        body,
        TestResponse,
      );
      if (mine !== this.#session) return false;
      this.test = r.ok
        ? { phase: 'ok', keyCount: r.keyCount }
        : { phase: 'failed', error: r.error };
      return r.ok;
    } catch (e) {
      if (mine !== this.#session) return false;
      this.test = { phase: 'failed', error: apiErrorMessage(e) };
      return false;
    }
  }

  /**
   * Add it, then read its nodes once (a Remnawave panel). Answers the backend
   * added, or null when the add was refused. A failed read is not a failed
   * add: FCP reads it again on its own.
   */
  async add(values: BackendFormValues): Promise<{ slug: string; name: string } | null> {
    const mine = this.#session;
    const backend = values.backend;
    this.added = 'running';
    this.problem = null;
    let saved: { slug: string; name: string };
    try {
      saved = await apiClient.post(
        '/api/v1/admin/backend-servers',
        { backend, ...backendPayload(values) },
        BackendServerAdmin,
      );
      void this.#qc.invalidateQueries({ queryKey: queryKeys.adminBackendServers });
    } catch (e) {
      if (mine !== this.#session) return null;
      this.added = 'failed';
      this.problem = apiErrorMessage(e);
      return null;
    }
    const current = mine === this.#session;
    const out = { slug: saved.slug, name: saved.name };
    if (current) {
      this.saved = out;
      this.added = 'yes';
    }
    if (backend !== 'remnawave') {
      invalidateServers(this.#qc);
      return out;
    }
    if (current) this.read = { phase: 'running' };
    try {
      const tree = await refreshServer(saved.slug);
      this.#qc.setQueryData(serverKeys.tree(saved.slug), tree);
      if (mine === this.#session) this.read = { phase: 'done', nodes: tree.nodes.length };
    } catch {
      if (mine === this.#session) this.read = { phase: 'failed' };
    } finally {
      invalidateServers(this.#qc);
    }
    return out;
  }
}
