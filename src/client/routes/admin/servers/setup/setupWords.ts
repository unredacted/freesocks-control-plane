/**
 * Set up FCP's words (./SetupPage.svelte and its steps). One sentence each;
 * scanned by src/client/lib/adminCopy.test.ts (glossary words, no em-dashes).
 */
const plural = (n: number, one: string, many: string) =>
  `${n.toLocaleString('en-US')} ${n === 1 ? one : many}`;

export const SETUP_WORDS = {
  title: 'Set up FCP',
  railNote: 'About 10 minutes. You can stop and come back.',
  connect: {
    action: 'Connect',
    test: 'Test connection',
    testing: 'Testing the connection…',
    reached: 'FCP reaches it.',
    otherTypes: 'Other backend types',
    advancedHint: 'name, slug, place, map, priority, limits, tiers',
  },
  consent: {
    title: 'Let FCP manage this backend',
    line: 'FCP reads its nodes every 10 minutes and can set up modes and nodes, until you turn it off in Settings.',
  },
  connected: {
    heading: 'Your backend is connected',
    description: 'FCP gives out keys from it and reads its nodes.',
    line: (name: string) => `${name} is connected.`,
    nodes: (n: number | null) =>
      n === null
        ? 'FCP reads its nodes within 10 minutes.'
        : `It has ${plural(n, 'node', 'nodes')}.`,
  },
  adopt: {
    heading: 'This backend already has nodes',
    description: 'FCP takes it over as it is.',
    line: (n: number) =>
      `It has ${plural(n, 'node', 'nodes')}. FCP keeps them and their keys, and sets up its modes around them.`,
    action: 'Adopt and continue',
  },
  members: {
    heading: 'How will members connect?',
    description: 'Pick one or more. You can add the others later.',
    recommended: 'Recommended to start',
    more: 'More modes',
    moreHint: 'XHTTP',
    list: {
      heading: 'Cover site and SNIs',
      line: 'REALITY borrows a real site, and FCP checks each SNI against it first.',
      site: 'Cover site',
      sitePlaceholder: 'site.example',
      siteHelp: 'A site that serves TLS 1.3. Add :port if it is not 443.',
      snis: 'SNIs',
      snisPlaceholder: 'a.example\nb.example',
      snisHelp: 'One per line. Each must be served by the cover site.',
      make: 'Make the SNI list',
      useExisting: 'Use an SNI list you have',
      makeNew: 'Make a new list',
      another: 'Use another list',
      tryOthers: 'Try other SNIs',
      checking: 'Checking the SNIs…',
    },
    alreadySetUp: 'This backend is set up already. Change its modes from its card on Nodes.',
    origin: {
      heading: 'Node hostnames',
      none: 'Add a DNS account first, so FCP can name WebSocket nodes.',
      add: 'Add a DNS account',
    },
  },
  setup: {
    heading: 'Set it up',
    description:
      'FCP makes the profile, a transport per mode and a group per mode on your backend.',
    start: 'Set up',
    again: 'Try again',
    running: 'Setting up…',
    done: 'Your backend is set up.',
  },
  node: { finish: 'Continue' },
  reach: {
    heading: 'Reach censored countries',
    description: 'Optional. Members in censored countries reach a node through provider addresses.',
    later: 'Later',
    account: {
      title: 'Add a provider account',
      line: 'Where FCP makes the addresses that front a node.',
      action: 'Add a provider account',
    },
    front: {
      title: 'Front a node',
      line: "Members get a provider address instead of the node's own.",
      action: 'Front a node',
    },
  },
  missing: {
    connect: 'Connect a backend first.',
    setup: 'Set the backend up first, with changes from here on.',
    done: 'An Outline server needs no modes or nodes from here.',
  },
  done: {
    heading: 'FCP is set up',
    description: 'Members can get keys once a node is live.',
    overview: 'Open Overview',
    modes: 'Connection modes',
  },
} as const;
