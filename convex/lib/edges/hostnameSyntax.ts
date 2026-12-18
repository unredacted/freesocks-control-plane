/**
 * Hostname and label syntax, apart from the minting in hostname.ts: that file
 * reads the word lists, and the origin probe's `"use node"` sockets need only
 * the syntax check (so the Node bundle carries no third-party package).
 */
import { addressFamily } from './ip';

const HOSTNAME_RE = /^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$/;
const LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

export function isValidLabel(label: string): boolean {
  return LABEL_RE.test(label);
}

export function isValidHostname(name: string): boolean {
  return HOSTNAME_RE.test(name) && addressFamily(name) === null;
}
