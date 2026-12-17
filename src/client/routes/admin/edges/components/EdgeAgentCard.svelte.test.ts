import { QueryClient } from '@tanstack/svelte-query';
import { flushSync, unmount } from 'svelte';
import { afterEach, describe, expect, test, vi } from 'vitest';
import type { EdgeAgentCommand } from '../../../../../shared/contracts/edges';
import { fetchEdgeAgentCommand } from '@client/lib/edgesApi';
import { mountWithQuery } from '../../../../testing/mountWithQuery';
import EdgeAgentCard from './EdgeAgentCard.svelte';

vi.mock('@client/lib/edgesApi', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@client/lib/edgesApi')>()),
  fetchEdgeAgentCommand: vi.fn(),
}));

const TOKEN = 'SECRETAGENTTOKEN0123456789abcdefg';
const line = (t: string) => `(umask 077; printf '%s\\n' '${t}' > /etc/localtonet/0a1b2c3d.token)`;
const view = (revealed: boolean): EdgeAgentCommand => ({
  state: 'ready',
  tokenName: 'fcp-agent-o2',
  revealed,
  lines: ['install -d -m 0700 /etc/localtonet', line(revealed ? TOKEN : '<token hidden>')],
  check: 'nc -z -w 3 127.0.0.1 443 && echo listener answers',
  image: 'localtonet/localtonet:9.0.0@sha256:' + 'a'.repeat(64),
  localIp: '127.0.0.1',
  localPort: 443,
  waiting: true,
});

let client: QueryClient;
let app: ReturnType<typeof mountWithQuery> | null = null;

function mount(waiting = true) {
  client = new QueryClient();
  app = mountWithQuery(client, EdgeAgentCard, { edgeId: 'e1', waiting });
  flushSync();
}
afterEach(() => {
  if (app) unmount(app);
  app = null;
  client.clear();
  vi.mocked(fetchEdgeAgentCommand).mockReset();
});

const button = (label: string) =>
  [...document.querySelectorAll('button')].find((b) => b.textContent?.trim() === label);
const text = () => document.body.textContent ?? '';

describe('The node agent card', () => {
  test('shows the command masked first, with no copy button', async () => {
    vi.mocked(fetchEdgeAgentCommand).mockResolvedValue(view(false));
    mount();
    await vi.waitFor(() => expect(text()).toContain('<token hidden>'));
    expect(fetchEdgeAgentCommand).toHaveBeenCalledWith('e1', false);
    expect(text()).toContain('waits for the LocalToNet agent');
    expect(text()).not.toContain(TOKEN);
    expect(button('Show token')).toBeTruthy();
    expect(document.querySelector('[aria-label="Copy the commands"]')).toBeNull();
  });

  test('reveals the token only when asked, and hides it again', async () => {
    vi.mocked(fetchEdgeAgentCommand).mockImplementation(async (_id, reveal) => view(!!reveal));
    mount();
    await vi.waitFor(() => expect(button('Show token')).toBeTruthy());
    button('Show token')!.click();
    await vi.waitFor(() => expect(text()).toContain(TOKEN));
    expect(fetchEdgeAgentCommand).toHaveBeenLastCalledWith('e1', true);
    expect(document.querySelector('[aria-label="Copy the commands"]')).not.toBeNull();
    button('Hide token')!.click();
    await vi.waitFor(() => expect(text()).not.toContain(TOKEN));
  });

  test('says why there is nothing to run', async () => {
    vi.mocked(fetchEdgeAgentCommand).mockResolvedValue({ state: 'no_tunnel' });
    mount();
    await vi.waitFor(() => expect(text()).toContain('Nothing to run yet'));
  });

  test('nothing to run yet: "Check again" asks again and shows the command once there is one', async () => {
    vi.mocked(fetchEdgeAgentCommand).mockResolvedValueOnce({ state: 'no_tunnel' });
    vi.mocked(fetchEdgeAgentCommand).mockResolvedValue(view(false));
    mount(false);
    await vi.waitFor(() => expect(button('Check again')).toBeTruthy());
    button('Check again')!.click();
    await vi.waitFor(() => expect(text()).toContain('<token hidden>'));
    expect(fetchEdgeAgentCommand).toHaveBeenCalledTimes(2);
    expect(button('Check again')).toBeUndefined();
  });

  test('opened before the tunnel is made, it asks again when the address starts to wait', async () => {
    vi.mocked(fetchEdgeAgentCommand).mockResolvedValueOnce({ state: 'no_tunnel' });
    vi.mocked(fetchEdgeAgentCommand).mockResolvedValue(view(false));
    client = new QueryClient();
    const props = $state({ edgeId: 'e1', waiting: false });
    app = mountWithQuery(client, EdgeAgentCard, props);
    flushSync();
    await vi.waitFor(() => expect(text()).toContain('Nothing to run yet'));
    props.waiting = true;
    flushSync();
    await vi.waitFor(() => expect(text()).toContain('<token hidden>'));
    expect(fetchEdgeAgentCommand).toHaveBeenCalledTimes(2);
  });
});
