import { createRawSnippet, flushSync, mount, unmount } from 'svelte';
import { afterEach, describe, expect, test } from 'vitest';
import NodeShell from './NodeShell.svelte';

let app: ReturnType<typeof mount> | null = null;
afterEach(() => {
  if (app) unmount(app);
  app = null;
  document.body.innerHTML = '';
});

const show = (current: 'overview' | 'transports', overviewListsIssues: boolean) => {
  app = mount(NodeShell, {
    target: document.body,
    props: {
      title: 'node-a',
      diagnosis: { kind: 'warn', label: 'No config profile' },
      verdict: 'Members cannot use this node. Assign a profile on the backend.',
      overviewListsIssues,
      back: { href: '/admin/servers/nodes', label: 'Nodes' },
      tabs: [
        { id: 'overview', label: 'Overview' },
        { id: 'transports', label: 'Transports' },
      ],
      current,
      hrefOf: (t: string) => `?tab=${t}`,
      onPick: () => {},
      children: createRawSnippet(() => ({ render: () => '<p>body</p>' })),
    },
  });
  flushSync();
};

const banner = () => document.querySelector('section[aria-label="Member availability"]');

describe('the node header banner', () => {
  test('on Overview, a warning its Action needed card lists is not said twice', () => {
    show('overview', true);
    expect(banner()).toBeNull();
  });

  test('on Overview with nothing listed, the banner is the only place it is said', () => {
    show('overview', false);
    expect(banner()?.textContent).toContain('No config profile');
  });

  test('on another tab the banner stays', () => {
    show('transports', true);
    expect(banner()?.textContent).toContain('Assign a profile');
  });
});
