import { describe, expect, test } from 'vitest';
import { withTab } from './detailsLink';

describe('withTab', () => {
  test('adds the tab to a node page fold address, other params kept', () => {
    expect(withTab('/admin/servers/nodes/u1?backend=b1&section=details', 'edges')).toBe(
      '/admin/servers/nodes/u1?backend=b1&section=details&tab=edges',
    );
  });

  test('replaces a tab already named', () => {
    expect(withTab('/x?section=details&tab=probes', 'edges')).toBe('/x?section=details&tab=edges');
  });

  test('an address with no query gets one', () => {
    expect(withTab('/admin/servers/origins/o1/details', 'edges')).toBe(
      '/admin/servers/origins/o1/details?tab=edges',
    );
  });
});
