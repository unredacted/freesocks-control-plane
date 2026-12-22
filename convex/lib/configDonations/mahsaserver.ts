/**
 * MahsaServer (mahsaserver.com): the pool behind the MahsaNG and MahsaVPN apps.
 *
 *  - One share link per config, never a subscription link. A name after the
 *    `#` is required; the API calls it the alias and can look one up by it.
 *  - `ads_url` is required, without a scheme or an `@` (`t.me/name`).
 *  - Every config is tested from outside Iran before it is handed out;
 *    `last_xray_run` says a test ran, `is_active` whether it is in the pool.
 *  - Mux and fragment stay off: their own guide advises it, and a REALITY
 *    config with a flow does not take mux.
 *  - `V1ListConfig` names no `id` in the published schema, so a config found
 *    through a list may only be known by its hash.
 */
import { readBoundedBody } from '../readBoundedBody';
import {
  DonationError,
  type DonationAdapter,
  type DonationClient,
  type DonationSubmission,
  type RemoteConfig,
  type RemoteRef,
} from './types';

const BASE = 'https://www.mahsaserver.com/backend/api/v1/config/';
const TIMEOUT_MS = 15_000;
/** One page of 100 configs with links of up to 8 KB each. */
const MAX_BODY = 2 * 1024 * 1024;
const PAGE = 100;
/** More configs than FCP may keep on one account (DONATION_MAX_TARGET), several times over. */
const MAX_PAGES = 10;
/** The pace other donor tools keep: one call a second. */
const PACE_MS = 1_000;
const DEFAULT_WAIT_MS = 30_000;
const MAX_WAIT_MS = 15 * 60_000;

const ID_RE = /^[A-Za-z0-9_-]{1,128}$/;
/** The donor limit, as their API words it. */
const QUOTA_RE = /submit up to|good-quality submission|can submit more/i;
const DUPLICATE_RE = /already (used|exist|donated)|same config/i;

const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

const obj = (x: unknown): Record<string, unknown> =>
  typeof x === 'object' && x !== null && !Array.isArray(x) ? (x as Record<string, unknown>) : {};

function idOf(x: unknown): string | null {
  const s = typeof x === 'number' ? String(x) : x;
  return typeof s === 'string' && ID_RE.test(s) ? s : null;
}

function numberOf(x: unknown): number | null {
  const n = typeof x === 'string' ? Number.parseFloat(x) : x;
  return typeof n === 'number' && Number.isFinite(n) ? n : null;
}

const refOf = (x: unknown): RemoteRef => ({ id: idOf(obj(x).id), hash: idOf(obj(x).hash) });

function aliasOf(url: unknown): string | null {
  if (typeof url !== 'string') return null;
  const at = url.indexOf('#');
  if (at < 0) return null;
  try {
    return decodeURIComponent(url.slice(at + 1)).trim() || null;
  } catch {
    return null;
  }
}

function configOf(x: unknown): RemoteConfig {
  const o = obj(x);
  return {
    ...refOf(o),
    alias: aliasOf(o.url),
    active: o.is_active === true,
    healthPercent: numberOf(o.health_status_percent),
    deliveries: numberOf(o.num_consumed),
    tested: typeof o.last_xray_run === 'string' && o.last_xray_run !== '',
  };
}

/** The wait a 429 asks for: its header, else the seconds in its text, else 30 s. */
function waitOf(res: Response, text: string): number {
  const header = Number(res.headers.get('retry-after') ?? '');
  const said = Number(/(\d+)\s*second/i.exec(text)?.[1] ?? '');
  const secs = header > 0 ? header : said > 0 ? said : 0;
  return secs > 0 ? Math.min(secs * 1000 + 1_000, MAX_WAIT_MS) : DEFAULT_WAIT_MS;
}

function failureOf(res: Response, text: string): DonationError {
  if (res.status === 401 || res.status === 403) return new DonationError('auth');
  if (res.status === 404) return new DonationError('not_found');
  if (res.status === 429) return new DonationError('rate_limited', waitOf(res, text));
  if (res.status >= 400 && res.status < 500) {
    if (QUOTA_RE.test(text)) return new DonationError('quota');
    if (DUPLICATE_RE.test(text)) return new DonationError('duplicate');
    return new DonationError('rejected');
  }
  return new DonationError('unreachable');
}

function createClient(token: string): DonationClient {
  let nextAt = 0;

  async function call(method: string, path: string, body?: unknown): Promise<unknown> {
    const pause = nextAt - Date.now();
    if (pause > 0) await sleep(pause);
    nextAt = Date.now() + PACE_MS;
    let res: Response;
    let text: string | null;
    try {
      res = await fetch(BASE + path, {
        method,
        headers: {
          authorization: `Token ${token}`,
          accept: 'application/json',
          ...(body === undefined ? {} : { 'content-type': 'application/json' }),
        },
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
        // A redirect would carry the token and a working key somewhere else.
        redirect: 'manual',
        signal: AbortSignal.timeout(TIMEOUT_MS),
      });
      text = await readBoundedBody(res, MAX_BODY);
    } catch {
      // The error's own text can name the request: only the code leaves here.
      throw new DonationError('unreachable');
    }
    if (res.status < 200 || res.status > 299) throw failureOf(res, text ?? '');
    if (text === null) throw new DonationError('unreachable');
    if (text === '') return null;
    try {
      return JSON.parse(text);
    } catch {
      throw new DonationError('unreachable');
    }
  }

  const payload = (s: DonationSubmission) => ({
    url: s.link,
    ads_url: s.adsUrl,
    pool: 'mahsa',
    use_mux: false,
    use_fragment: false,
  });

  const pathOf = (ref: RemoteRef): string => {
    const key = ref.id ?? ref.hash;
    if (!key) throw new DonationError('not_found');
    return `${encodeURIComponent(key)}/`;
  };

  const countOf = (x: unknown): number => Math.max(0, Math.trunc(numberOf(obj(x).count) ?? 0));

  return {
    async check() {
      const total = countOf(await call('GET', '?limit=1'));
      const active = countOf(await call('GET', '?limit=1&is_active=true'));
      return { total, active };
    },
    async create(s) {
      return refOf(await call('POST', '', payload(s)));
    },
    async update(ref, s) {
      const next = refOf(await call('PATCH', pathOf(ref), payload(s)));
      return { id: next.id ?? ref.id, hash: next.hash ?? ref.hash };
    },
    async remove(ref) {
      try {
        await call('DELETE', pathOf(ref));
      } catch (err) {
        if (err instanceof DonationError && err.code === 'not_found') return;
        throw err;
      }
    },
    async list() {
      const out: RemoteConfig[] = [];
      for (let page = 0; page < MAX_PAGES; page++) {
        const res = obj(await call('GET', `?limit=${PAGE}&offset=${page * PAGE}`));
        const results = Array.isArray(res.results) ? res.results : null;
        // An answer of another shape is no list: read as empty it would look
        // like every config was dropped.
        if (!results) throw new DonationError('unreachable');
        out.push(...results.map(configOf));
        if (results.length === 0 || out.length >= countOf(res)) return out;
      }
      // A list cut short says nothing about the configs missing from it.
      throw new DonationError('unreachable');
    },
    async findByAlias(alias) {
      const res = obj(await call('GET', `?limit=${PAGE}&alias=${encodeURIComponent(alias)}`));
      if (!Array.isArray(res.results)) throw new DonationError('unreachable');
      return res.results.map(configOf).find((c) => c.alias === alias) ?? null;
    },
  };
}

export const mahsaserver: DonationAdapter = {
  linkSchemes: ['vless', 'vmess', 'trojan', 'ss'],
  audienceCountries: ['IR'],
  client: createClient,
};
