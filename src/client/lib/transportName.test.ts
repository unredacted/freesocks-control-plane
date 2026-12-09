import { describe, expect, test } from 'vitest';
import { tagOfName, transportName } from './transportName';

describe('transportName', () => {
  test('the mode name whose tag it is', () => {
    expect(tagOfName('Freedom-Reality')).toBe('FREEDOM_REALITY');
    expect(transportName('FREEDOM_REALITY', ['Freedom-WebSocket', 'Freedom-Reality'])).toBe(
      'Freedom-Reality',
    );
  });

  test('otherwise the tag read as words', () => {
    expect(transportName('FREEDOM_WEBSOCKET')).toBe('Freedom WebSocket');
    expect(transportName('FREEDOM_XHTTP')).toBe('Freedom XHTTP');
    expect(transportName('FREEDOM_REALITY', [null, ''])).toBe('Freedom REALITY');
    expect(transportName('PRIVACY_HYSTERIA2')).toBe('Privacy Hysteria2');
  });

  test("a mode's encrypted twin: the mode's name, encrypted", () => {
    expect(transportName('VLESS_WS_CDN_E')).toBe('VLESS WebSocket CDN, encrypted');
    expect(transportName('FREEDOM_WEBSOCKET_E', ['Freedom-WebSocket'])).toBe(
      'Freedom-WebSocket, encrypted',
    );
    // The twin's own tag named by a mode still wins.
    expect(transportName('FREEDOM_E', ['Freedom-E'])).toBe('Freedom-E');
    // A lone E is a word, not a twin.
    expect(transportName('E')).toBe('E');
  });

  test('something that is not a tag stays as it is', () => {
    expect(transportName('vless-ws')).toBe('vless-ws');
    expect(transportName('freedomweb2hl30v')).toBe('freedomweb2hl30v');
    expect(transportName(null)).toBe('a transport');
  });
});
