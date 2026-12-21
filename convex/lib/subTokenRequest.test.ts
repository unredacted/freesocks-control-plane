import { describe, expect, test } from 'vitest';
import { SUB_TOKEN_HEADER, subTokenOf } from './subTokenRequest';

const req = (path: string, headers: Record<string, string> = {}) =>
  new Request(`https://fcp.example${path}`, { headers });
const tok = '0123456789abcdef0123456789abcdef';

describe('subTokenOf', () => {
  test('reads the header Caddy sets, ignoring the placeholder path', () => {
    expect(subTokenOf(req('/api/v1/sub/-', { [SUB_TOKEN_HEADER]: tok }))).toBe(tok);
  });

  test('the header wins over a path token', () => {
    expect(subTokenOf(req('/api/v1/sub/other', { [SUB_TOKEN_HEADER]: tok }))).toBe(tok);
  });

  test('falls back to the path without Caddy', () => {
    expect(subTokenOf(req(`/api/v1/sub/${tok}`))).toBe(tok);
    expect(subTokenOf(req(`/api/v1/sub/${tok}/`))).toBe(tok);
    expect(subTokenOf(req(`/api/v1/sub/${tok}?flag=1`))).toBe(tok);
  });

  test('names no token for the bare prefix or a placeholder that lost its header', () => {
    expect(subTokenOf(req('/api/v1/sub/'))).toBe('');
    expect(subTokenOf(req('/api/v1/sub/-'))).toBe('');
    expect(subTokenOf(req('/api/v1/sub/-', { [SUB_TOKEN_HEADER]: '  ' }))).toBe('');
  });

  test('refuses an unbounded value from either source', () => {
    const long = 'a'.repeat(257);
    expect(subTokenOf(req('/api/v1/sub/-', { [SUB_TOKEN_HEADER]: long }))).toBe('');
    expect(subTokenOf(req(`/api/v1/sub/${long}`))).toBe('');
  });
});
