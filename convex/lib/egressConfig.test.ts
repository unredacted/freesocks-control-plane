import { describe, expect, it } from 'vitest';
import {
  EGRESS_DEFAULT_RULES,
  EGRESS_MAX_RULES,
  parseEgressRule,
  sanitizeEgressRules,
  sanitizeProbeUrl,
} from './egressConfig';

describe('parseEgressRule', () => {
  it('accepts domain: and full: rules, normalized', () => {
    expect(parseEgressRule(' Domain:Gemini.Google.com. ')).toEqual({
      rule: 'domain:gemini.google.com',
    });
    expect(parseEgressRule('full:aistudio.google.com')).toEqual({
      rule: 'full:aistudio.google.com',
    });
  });

  it("accepts a company's own top-level domain, never a generic one", () => {
    expect(parseEgressRule('domain:google')).toEqual({ rule: 'domain:google' });
    expect('error' in parseEgressRule('domain:com')).toBe(true);
    expect('error' in parseEgressRule('domain:localhost')).toBe(true);
    expect('error' in parseEgressRule('full:google')).toBe(true);
  });

  it('refuses geosite, keywords, regexps and junk', () => {
    expect(parseEgressRule('geosite:google')).toEqual({
      error: 'geosite lists are not accepted yet',
    });
    for (const bad of ['keyword:google', 'regexp:.*', 'google.com', 'domain:', 'domain:a b', 7])
      expect('error' in parseEgressRule(bad)).toBe(true);
  });
});

describe('sanitizeEgressRules', () => {
  it('keeps the defaults as they are', () => {
    expect(sanitizeEgressRules([...EGRESS_DEFAULT_RULES])).toEqual([...EGRESS_DEFAULT_RULES]);
  });

  it('includes all of Google and YouTube by default', () => {
    for (const r of ['domain:google.com', 'domain:googlevideo.com', 'domain:youtube.com'])
      expect(EGRESS_DEFAULT_RULES).toContain(r);
  });

  it('drops unusable entries, dedupes, and caps', () => {
    expect(sanitizeEgressRules(['domain:a.com', 'nope', 'DOMAIN:a.com'])).toEqual(['domain:a.com']);
    const many = Array.from({ length: EGRESS_MAX_RULES + 10 }, (_, i) => `domain:s${i}.com`);
    expect(sanitizeEgressRules(many)).toHaveLength(EGRESS_MAX_RULES);
    expect(sanitizeEgressRules('domain:a.com')).toBeNull();
  });
});

describe('sanitizeProbeUrl', () => {
  it('accepts https only, without credentials', () => {
    expect(sanitizeProbeUrl('https://www.gstatic.com/generate_204')).toBe(
      'https://www.gstatic.com/generate_204',
    );
    expect(sanitizeProbeUrl('http://www.gstatic.com/generate_204')).toBeNull();
    expect(sanitizeProbeUrl('https://u:p@example.com/')).toBeNull();
    expect(sanitizeProbeUrl('not a url')).toBeNull();
  });
});
