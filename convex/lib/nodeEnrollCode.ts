/**
 * Node enrollment codes: `FSE-XXXX-XXXX` (docs/servers.md "Installing a node
 * with one line"). Pure helpers.
 *
 * A code is a BEARER SECRET for 30 minutes and one exchange: whoever holds it
 * gets this node's token. So only a peppered keyed hash is stored
 * (`nodeEnrollCodes.codeHash`), never the code. 8 Crockford base32 characters
 * are 40 bits: with one exchange per IP every six minutes (policy
 * `node.enroll.exchange`) and a 30-minute life, guessing one is hopeless.
 * Same alphabet and forgiving reading as the referral (`FSR-`) and membership
 * (`FSM-`) codes.
 */
import { hmacSha256Hex } from './crypto';

// Crockford base32 (no I, L, O, U). A byte masked with 31 maps uniformly.
const ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
const DATA_LEN = 8;
const VALID = /^FSE-[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}$/;

/** How long a code works after it is made. */
export const ENROLL_CODE_TTL_MS = 30 * 60_000;
/** How long a used or expired code is kept (the dialog's "code used HH:MM"). */
export const ENROLL_CODE_KEEP_MS = 7 * 86_400_000;

export function generateNodeEnrollCode(): string {
  const buf = new Uint8Array(DATA_LEN);
  crypto.getRandomValues(buf);
  let s = '';
  for (const b of buf) s += ALPHABET[b & 31];
  return `FSE-${s.slice(0, 4)}-${s.slice(4, 8)}`;
}

/**
 * Canonicalize what an operator typed: uppercase, drop spaces and hyphens and a
 * leading "FSE", read I/L as 1 and O as 0, regroup as `FSE-XXXX-XXXX`. Anything
 * that is not 8 data characters comes back unchanged (and matches no code).
 */
export function normalizeNodeEnrollCode(input: string): string {
  let s = input.toUpperCase().replace(/[\s-]/g, '');
  if (s.startsWith('FSE')) s = s.slice(3);
  s = s.replace(/[ILO]/g, (c) => (c === 'O' ? '0' : '1'));
  if (s.length !== DATA_LEN) return input;
  return `FSE-${s.slice(0, 4)}-${s.slice(4, 8)}`;
}

export function isValidNodeEnrollCode(normalized: string): boolean {
  return VALID.test(normalized);
}

/** The pepper the code hash is keyed with; null when the deployment has none. */
export function enrollPepper(): string | null {
  return process.env.ACCOUNT_ID_PEPPER || null;
}

/** The stored form: HMAC-SHA256(pepper, "node-enroll:" + normalized code). */
export function nodeEnrollCodeHash(pepper: string, normalized: string): Promise<string> {
  return hmacSha256Hex(pepper, `node-enroll:${normalized}`);
}
