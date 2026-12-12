/**
 * Set up FCP's words (./SetupPage.svelte and its steps). One sentence each;
 * scanned by src/client/lib/adminCopy.test.ts (glossary words, no em-dashes).
 */
export const SETUP_WORDS = {
  title: 'Set up FCP',
  railNote: 'About 10 minutes. You can stop and come back.',
  adopt: {
    heading: 'Adopt this backend?',
    description: 'Confirm that FCP can manage this backend when you run setup.',
    action: 'Confirm adoption',
  },
  members: {
    heading: 'How will members connect?',
    description: 'Pick one or more. You can add the others later.',
    more: 'More modes',
    moreHint: 'XHTTP',
    list: {
      heading: 'Cover site and SNIs',
      line: 'For REALITY, at least one server name (SNI) must pass a check against the cover site.',
      site: 'Cover site',
      sitePlaceholder: 'site.example',
      siteHelp: 'A site that serves TLS 1.3. Add :port if it is not 443.',
      snis: 'SNIs',
      snisPlaceholder: 'a.example\nb.example',
      snisHelp: 'One per line. Each must be served by the cover site.',
      make: 'Create SNI list',
      useExisting: 'Use existing list',
      makeNew: 'Make a new list',
      another: 'Use another list',
      tryOthers: 'Try other SNIs',
      checking: 'Checking the SNIs…',
    },
    alreadySetUp:
      'These modes are already set up. To change them, open the backend details on Nodes.',
    origin: {
      heading: 'Node hostnames',
      none: 'Add a DNS account first, so FCP can name WebSocket nodes.',
      add: 'Add a DNS account',
    },
  },
  node: { finish: 'Continue' },
  reach: {
    heading: 'Add a provider address?',
    description:
      'Optional for direct connections. You can add provider addresses later from Nodes.',
    later: 'Skip for now',
    account: {
      title: 'Provider account',
      line: 'Choose the provider that will supply the address.',
      action: 'Add account',
    },
    front: {
      title: 'Node address',
      line: "Members get a provider address instead of the node's own.",
      action: 'Front a node',
    },
  },
  missing: {
    connect: 'Connect a backend first.',
    setup: 'Finish backend setup before adding a node.',
    done: 'An Outline server needs no modes or nodes from here.',
  },
  done: {
    heading: 'Setup finished',
    description: 'Members can get keys once a node is live.',
    overview: 'Open Overview',
    modes: 'Connection modes',
  },
} as const;
