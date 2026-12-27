/**
 * The returning-member question, browser side (docs/privacy.md §7c): who is
 * asked, when this browser asks again, and how an answer leaves.
 *
 * WHO is decided here, from what the page already loads for the member's own
 * usage graph. The server is never told that this member was found to be
 * returning.
 *
 * HOW an answer leaves is the analytics.ts rule: a raw fetch with
 * `credentials: 'omit'`, NEVER apiClient, whose session cookie and PoP signature
 * would bind the answer to the account. It is sealed like the other member
 * writes, so the CDN cannot read it, and it is not sent at all by a build that
 * cannot seal.
 */
import {
  RETURN_QUESTION_PATH,
  type ReturnAnswer,
  RETURN_ANSWERS,
  isReturnQuestionLocale,
  type ReturnCounted,
} from '@shared/contracts/returnQuestion';

const DAY_MS = 86_400_000;
/** The key's age and its unused stretch before the question fits. */
export const UNUSED_DAYS = 14;
/** After it was shown once, answered or not, this browser rests this long. */
export const REST_DAYS = 90;
/** The day it was last shown (YYYY-MM-DD). Says nothing about the answer. */
export const RETURN_ASKED_KEY = 'fs_return_asked';

/** Pure, so each rule is unit-tested. Anything unknown means: do not ask. */
export function shouldAskReturning(o: {
  /** publicConfig.returnQuestion */
  enabled: boolean | undefined;
  /** This build can seal the answer. */
  canSeal: boolean;
  locale: string;
  status: string | undefined;
  issuedAt: string | undefined;
  /** Daily traffic, oldest first; one zero per unused day. Null = could not be read. */
  points: readonly number[] | null | undefined;
  /** RETURN_ASKED_KEY's value; undefined = the browser keeps nothing (then never ask). */
  lastAsked: string | null | undefined;
  now: number;
}): boolean {
  if (!o.enabled || !o.canSeal || !isReturnQuestionLocale(o.locale)) return false;
  // A key over its limit, switched off or expired was not left unused by choice.
  if (o.status !== 'active' || !o.issuedAt) return false;
  const issued = Date.parse(o.issuedAt);
  if (!Number.isFinite(issued) || o.now - issued < UNUSED_DAYS * DAY_MS) return false;
  if (!o.points || o.points.length < UNUSED_DAYS) return false;
  if (o.points.slice(-UNUSED_DAYS).some((n) => n !== 0)) return false;
  if (o.lastAsked === undefined) return false;
  if (o.lastAsked === null) return true;
  const last = Date.parse(o.lastAsked);
  return !Number.isFinite(last) || o.now - last >= REST_DAYS * DAY_MS;
}

/** Null = never asked here; undefined = storage is off, so it could not rest. */
export function readLastAsked(): string | null | undefined {
  try {
    return localStorage.getItem(RETURN_ASKED_KEY);
  } catch {
    return undefined;
  }
}

/** Returns false when nothing could be kept (then the card must not show). */
export function rememberAsked(now: number): boolean {
  try {
    localStorage.setItem(RETURN_ASKED_KEY, new Date(now).toISOString().slice(0, 10));
    return true;
  } catch {
    return false;
  }
}

export function clearReturnAsked(): void {
  try {
    localStorage.removeItem(RETURN_ASKED_KEY);
  } catch {
    /* storage disabled: nothing was kept */
  }
}

/** The answers in a random order, `other` last, so no answer gains from being first. */
export function shuffledAnswers(random: () => number = Math.random): ReturnAnswer[] {
  const rest = RETURN_ANSWERS.filter((a) => a !== 'other');
  for (let i = rest.length - 1; i > 0; i--) {
    const j = Math.floor(random() * (i + 1));
    [rest[i], rest[j]] = [rest[j]!, rest[i]!];
  }
  return [...rest, 'other'];
}

/** Send one count. True = the server took it. Never throws. */
export async function sendReturnCount(value: ReturnCounted, language: string): Promise<boolean> {
  try {
    const hpke = await import('./hpke');
    // One more try when the server's key rolled over meanwhile (it refuses
    // before opening the body, so nothing was counted), as apiClient does.
    for (let attempt = 0; attempt < 2; attempt++) {
      const seal = await hpke.prepareOutbound(
        RETURN_QUESTION_PATH,
        'POST',
        JSON.stringify({ value, language }),
      );
      if (seal?.policy.request !== 'seal' || seal.body === undefined) return false;
      const res = await fetch(RETURN_QUESTION_PATH, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: seal.body,
        credentials: 'omit',
        keepalive: true,
      });
      if (res.ok) return true;
      if (res.status !== 503 || !seal.recipientKid) return false;
      hpke.invalidateEpoch(seal.recipientKid);
    }
  } catch {
    /* offline, or no server key right now */
  }
  return false;
}
