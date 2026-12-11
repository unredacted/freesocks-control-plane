/**
 * The Google Project Shield SITE API: the whole of it that FCP calls.
 *
 * Shield's API is per site and small. It reads and sets a site's reCAPTCHA
 * switch and its address allow and deny lists, invalidates its cache and
 * returns its traffic figures. It cannot make a site, add a hostname, set the
 * origin or touch a certificate: those exist only in the dashboard. FCP uses
 * three reads:
 *
 *  - `GET /api/sites/{site}/ip-allowlists`: the cheapest authenticated read
 *    with no documented quota, used to prove the key belongs to the site.
 *  - `GET /api/sites/{site}/recaptcha`: whether the site challenges browsers.
 *    A tunnel is not a browser, so a site with it on cannot carry one.
 *  - `GET /api/metrics/site/{site}`: the site's traffic by minute, for an
 *    operator looking at one front. One request a minute and 30 a day per
 *    site, so it is read only on that request and never by a cron.
 *
 * The key travels in the `X-Api-Key` header, except to the metrics endpoint,
 * which accepts it only as the `api_key` query parameter (observed 2026-12-10:
 * the header alone answers 401 there). `providerFetch` errors carry no URL, so
 * the key cannot leave through one.
 *
 * Sources: support.google.com/project-shield/answer/17049346 (allowlists and
 * the `X-Api-Key` header), /17026475 (reCAPTCHA), /17043952 (metrics), read
 * 2026-12-10; the reCAPTCHA read and the response shapes observed the same day.
 */
import { z } from 'zod';
import { EdgeProviderError, providerFetch } from '../http';
import type { ProjectShieldConfig } from '../types';

export const PROJECT_SHIELD_API = 'https://api.projectshield.withgoogle.com';

type Keyed = Pick<ProjectShieldConfig, 'apiKey' | 'siteId'>;

const Allowlists = z.array(z.looseObject({ name: z.string().optional() }));
const Recaptcha = z.looseObject({ enable_recaptcha: z.boolean() });
const Rates = z.record(z.string(), z.number()).nullable().optional();
const Metrics = z.looseObject({
  data: z.record(
    z.string(),
    z.looseObject({
      site_traffic: Rates,
      http_status_codes: Rates,
      origin_status_codes: Rates,
    }),
  ),
});

function siteIdOf(cfg: Keyed, step: string): string {
  if (!/^[0-9]{6,24}$/.test(cfg.siteId ?? ''))
    throw new EdgeProviderError(`projectShield ${step}: no site id`, {
      provider: 'projectShield',
      step,
      code: 'shield_site_missing',
      retryable: false,
      timedOut: false,
    });
  return cfg.siteId;
}

/**
 * A refused key reads the same whatever was wrong (a wrong key, a wrong site
 * id, or API access switched off for the site): reported as `token_rejected`,
 * with Shield's own sentence kept on the diagnostic calls.
 */
function refusedKey(step: string, e: EdgeProviderError): EdgeProviderError {
  return new EdgeProviderError(`projectShield key refused on ${step}`, {
    provider: 'projectShield',
    step,
    status: e.meta.status,
    code: 'token_rejected',
    ...(e.meta.detail ? { detail: e.meta.detail } : {}),
    retryable: false,
    timedOut: false,
  });
}

async function call<T>(
  cfg: Keyed,
  step: string,
  path: string,
  schema: z.ZodType<T>,
  query?: Record<string, string>,
): Promise<T> {
  const url = new URL(`${PROJECT_SHIELD_API}${path}`);
  for (const [k, v] of Object.entries(query ?? {})) url.searchParams.set(k, v);
  try {
    return await providerFetch({
      provider: 'projectShield',
      step,
      url: url.toString(),
      method: 'GET',
      // The metrics endpoint takes the key in its query only.
      headers: query?.api_key ? {} : { 'x-api-key': cfg.apiKey },
      schema,
      secrets: [cfg.apiKey],
    });
  } catch (e) {
    if (e instanceof EdgeProviderError && (e.meta.status === 401 || e.meta.status === 403))
      throw refusedKey(step, e);
    throw e;
  }
}

/** How many allowlists the site has: the read that proves the key is the site's. */
export async function readAllowlistCount(cfg: Keyed, step: string): Promise<number> {
  const lists = await call(
    cfg,
    step,
    `/api/sites/${siteIdOf(cfg, step)}/ip-allowlists`,
    Allowlists,
  );
  return lists.length;
}

/** Whether the site's reCAPTCHA is on. */
export async function readRecaptcha(cfg: Keyed, step: string): Promise<boolean> {
  const r = await call(cfg, step, `/api/sites/${siteIdOf(cfg, step)}/recaptcha`, Recaptcha);
  return r.enable_recaptcha;
}

/** A site's last hour, summed: requests, how many failed, and the answers by status. */
export interface ShieldTraffic {
  minutes: number;
  requests: number;
  errors: number;
  /** What Shield answered members with, by status (requests in the window). */
  statuses: Record<string, number>;
  /** What the origin answered Shield with, by status. */
  originStatuses: Record<string, number>;
}

/**
 * The site's traffic over the last hour. Shield reports each minute as
 * requests a second, so a minute's count is sixty times its figure. The whole
 * site's, every hostname together: Shield does not split it by name.
 */
export async function readTraffic(cfg: Keyed, step: string): Promise<ShieldTraffic> {
  const m = await call(cfg, step, `/api/metrics/site/${siteIdOf(cfg, step)}`, Metrics, {
    api_key: cfg.apiKey,
    timespan: '1H',
  });
  const out: ShieldTraffic = {
    minutes: 0,
    requests: 0,
    errors: 0,
    statuses: {},
    originStatuses: {},
  };
  const add = (into: Record<string, number>, rates: Record<string, number> | null | undefined) => {
    for (const [k, v] of Object.entries(rates ?? {})) into[k] = (into[k] ?? 0) + v * 60;
  };
  for (const minute of Object.values(m.data)) {
    out.minutes += 1;
    const t = minute.site_traffic ?? {};
    out.requests += ((t.http_oks ?? 0) + (t.http_errors ?? 0)) * 60;
    out.errors += (t.http_errors ?? 0) * 60;
    add(out.statuses, minute.http_status_codes);
    add(out.originStatuses, minute.origin_status_codes);
  }
  const round = (r: Record<string, number>) =>
    Object.fromEntries(Object.entries(r).map(([k, v]) => [k, Math.round(v)]));
  return {
    minutes: out.minutes,
    requests: Math.round(out.requests),
    errors: Math.round(out.errors),
    statuses: round(out.statuses),
    originStatuses: round(out.originStatuses),
  };
}
