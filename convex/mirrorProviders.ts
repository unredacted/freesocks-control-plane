/**
 * S3 subscription-mirror providers — the DB half of the censorship-resistance
 * hedge, fully CMS-managed (replaced the S3_MIRRORS_ENABLED / S3_PROVIDER_* env
 * scheme). A sibling of backendServers.ts: a variable-length pool of
 * secret-bearing rows.
 *
 * Every function here is INTERNAL. The actions in convex/storage.ts ("use node",
 * so they can't define queries) call `listActiveWithSecret` to get the providers
 * to upload to, and `anyActive` as the cheap issuance gate. The admin CMS reaches
 * the *masked* CRUD (no secretAccessKey ever leaves the server) via the
 * admin-gated HTTP layer. Mirroring is ACTIVE iff ≥1 row is `isActive`.
 *
 * The secret invariant mirrors backendServers: `secretAccessKey` is stored on
 * create/edit, read back ONLY by the storage actions, and surfaced to the admin
 * as a `secretAccessKeySet` boolean. `accessKeyId` is the public half of the
 * keypair (shown). Nothing here is logged.
 */
import { internalMutation, internalQuery } from './_generated/server';
import type { DatabaseReader, MutationCtx } from './_generated/server';
import type { Doc } from './_generated/dataModel';
import { ConvexError, v } from 'convex/values';
import { internal } from './_generated/api';
import { writeAuditLog } from './lib/audit';
import { checkInfraUrl } from './lib/urlSafety';
import { copiesOnProvider } from './mirrorCopies';
import { openRecordsName } from './mirrorUploads';

/**
 * Validate a provider's endpoint + public URL (shape + the SSRF denylist):
 * FCP fetches the endpoint on every mirror upload, so a registered provider is
 * an outbound-request primitive like a backend server row. (Review D-M4.)
 */
function checkProviderUrls(endpoint: string, publicUrl: string): void {
  const ep = checkInfraUrl(endpoint);
  if (!ep.ok) throw new ConvexError({ code: 'validation', message: `The endpoint ${ep.reason}` });
  const pu = checkInfraUrl(publicUrl);
  if (!pu.ok) throw new ConvexError({ code: 'validation', message: `The public URL ${pu.reason}` });
}

/**
 * One active provider with its full credentials, shaped exactly like
 * storage.ts's `S3Provider` (structurally identical, so it passes straight into
 * uploadToProviders). Exported + used as the explicit handler return type so the
 * shape survives Convex's cross-module codegen into the "use node" storage actions.
 */
export interface MirrorProvider {
  name: string;
  endpoint: string;
  bucket: string;
  publicUrl: string;
  region: string;
  accessKeyId: string;
  secretAccessKey: string;
}

function toProvider(r: Doc<'mirrorProviders'>): MirrorProvider {
  return {
    name: r.name,
    endpoint: r.endpoint,
    bucket: r.bucket,
    publicUrl: r.publicUrl,
    region: r.region,
    accessKeyId: r.accessKeyId,
    secretAccessKey: r.secretAccessKey,
  };
}

/** Uppercase + dedupe ISO-3166-1 alpha-2 codes; drop anything not 2 letters. */
function normalizeCountryCodes(raw: string[] | undefined): string[] {
  if (!raw) return [];
  const seen = new Set<string>();
  for (const c of raw) {
    const cc = c.trim().toUpperCase();
    if (/^[A-Z]{2}$/.test(cc)) seen.add(cc);
  }
  return [...seen];
}

/** Admin-safe view: everything EXCEPT the secret, which becomes a boolean. */
async function mapProviderAdmin(db: DatabaseReader, r: Doc<'mirrorProviders'>) {
  const held = await copiesOnProvider(db, r.name);
  return {
    id: r._id as string,
    name: r.name,
    endpoint: r.endpoint,
    bucket: r.bucket,
    publicUrl: r.publicUrl,
    region: r.region,
    accessKeyId: r.accessKeyId,
    secretAccessKeySet: r.secretAccessKey.length > 0,
    countryCodes: r.countryCodes ?? [],
    isActive: r.isActive,
    priority: r.priority,
    // Members' mirrors on it (exact up to the cap), and whether it is being removed.
    mirrors: held.count,
    mirrorsCapped: held.capped,
    removing: r.removing === true,
    createdAt: new Date(r._creationTime).toISOString(),
    updatedAt: new Date(r.updatedAt).toISOString(),
  };
}

/**
 * A provider's name is the match key of every copy on it (refresh, delete,
 * withdrawal), so it cannot change while it holds any, nor before the ledger
 * has its legacy rows (it cannot yet tell).
 */
async function assertRenamable(db: DatabaseReader, name: string): Promise<void> {
  const seeded = !!(await db
    .query('appState')
    .withIndex('by_key', (q) => q.eq('key', 'mirror-copies:seeded'))
    .unique());
  if (
    seeded &&
    (await copiesOnProvider(db, name, 1)).count === 0 &&
    !(await openRecordsName(db, name))
  )
    return;
  throw new ConvexError({
    code: 'validation',
    message:
      'This provider holds member mirrors (or a pending clean-up of one), so its name cannot change (it is how each mirror finds its bucket). Add a new provider instead.',
  });
}

// --- consumed by the storage actions (full secrets, internal only) -----------

/** Active providers WITH their secrets, ascending by priority. Where new mirrors go. */
export const listActiveWithSecret = internalQuery({
  args: {},
  handler: async (ctx): Promise<MirrorProvider[]> => {
    const rows = await ctx.db
      .query('mirrorProviders')
      .withIndex('by_active', (q) => q.eq('isActive', true))
      .collect();
    return rows
      .filter((r) => r.removing !== true)
      .sort((a, b) => a.priority - b.priority)
      .map(toProvider);
  },
});

/**
 * The providers a refresh writes to WITH their secrets: every provider, active
 * or not, except one being removed (`removing` names those; their copies are
 * left to the withdrawal). Deactivating a provider stops handing it to new
 * mirrors; the mirrors members already hold on it keep being refreshed (a stub,
 * a rotated address and a held key must reach them too). Removing it withdraws
 * them.
 */
export const refreshSet = internalQuery({
  args: {},
  handler: async (ctx): Promise<{ targets: MirrorProvider[]; removing: string[] }> => {
    const rows = await ctx.db.query('mirrorProviders').collect();
    return {
      targets: rows
        .filter((r) => r.removing !== true)
        .sort((a, b) => a.priority - b.priority)
        .map(toProvider),
      removing: rows.filter((r) => r.removing === true).map((r) => r.name),
    };
  },
});

/**
 * ALL providers WITH their secrets (active or not). Used by the teardown delete
 * path so a provider that was since *deactivated* still has its stale mirror
 * objects cleaned up (uploadToProviders only ever writes to active ones).
 */
export const listAllWithSecret = internalQuery({
  args: {},
  handler: async (ctx): Promise<MirrorProvider[]> => {
    const rows = await ctx.db.query('mirrorProviders').collect();
    return rows.map(toProvider);
  },
});

/** Cheap gate: is any mirror provider configured + enabled? */
export const anyActive = internalQuery({
  args: {},
  handler: async (ctx): Promise<boolean> => {
    const one = await ctx.db
      .query('mirrorProviders')
      .withIndex('by_active', (q) => q.eq('isActive', true))
      .first();
    return one !== null;
  },
});

// The one full mirror pass (`storage.drainMirrors`, asked for by
// `scheduleMirrorRefresh` whenever members must stop receiving something): at
// most one runs. A request while one runs makes it go round once more at its
// end, so every key is rendered after the latest change and a burst of changes
// costs one more pass, not one each. A pass not heard from for
// MIRROR_PASS_STALE_MS died (its action threw): the next request starts anew.
const MIRROR_PASS_KEY = 'mirror:pass';
const MIRROR_PASS_STALE_MS = 30 * 60_000;

interface MirrorPass {
  running: boolean;
  again: boolean;
  /** A request absorbed for the next round asked for a FULL round (every key rendered). */
  againFull?: boolean;
  at: number;
}

async function mirrorPassOf(db: DatabaseReader) {
  const row = await db
    .query('appState')
    .withIndex('by_key', (q) => q.eq('key', MIRROR_PASS_KEY))
    .unique();
  let pass: MirrorPass = { running: false, again: false, at: 0 };
  try {
    if (row) pass = { ...pass, ...(JSON.parse(row.value) as Partial<MirrorPass>) };
  } catch {
    // An unreadable row is no pass at all.
  }
  return { row, pass };
}

async function writeMirrorPass(
  ctx: MutationCtx,
  row: Doc<'appState'> | null,
  pass: MirrorPass,
): Promise<void> {
  const value = JSON.stringify(pass);
  if (row) await ctx.db.patch(row._id, { value, updatedAt: Date.now() });
  else await ctx.db.insert('appState', { key: MIRROR_PASS_KEY, value, updatedAt: Date.now() });
}

/**
 * A requested pass starts: true = it is THE pass now; false = one runs and goes round
 * again. `full` (the default): the round renders every key; false: a change-triggered
 * round, which skips keys whose delivery token has not moved (storage.ts). One full
 * request among those absorbed makes the next round full.
 */
export const claimMirrorPass = internalMutation({
  args: { full: v.optional(v.boolean()) },
  handler: async (ctx, { full }): Promise<boolean> => {
    const now = Date.now();
    const wantsFull = full !== false;
    const { row, pass } = await mirrorPassOf(ctx.db);
    if (pass.running && pass.at > now - MIRROR_PASS_STALE_MS) {
      if (!pass.again || (wantsFull && !pass.againFull))
        await writeMirrorPass(ctx, row, {
          ...pass,
          again: true,
          againFull: pass.againFull === true || wantsFull,
        });
      return false;
    }
    await writeMirrorPass(ctx, row, { running: true, again: false, againFull: false, at: now });
    return true;
  },
});

/**
 * The pass finished a run (`done`: it reached the last key). Returns whether it goes round
 * again, and whether that round is a full one (a full request was among those absorbed).
 */
export const noteMirrorPass = internalMutation({
  args: { done: v.boolean() },
  handler: async (ctx, { done }): Promise<{ again: boolean; full: boolean }> => {
    const now = Date.now();
    const { row, pass } = await mirrorPassOf(ctx.db);
    if (!done) {
      await writeMirrorPass(ctx, row, { ...pass, running: true, at: now });
      return { again: false, full: false };
    }
    await writeMirrorPass(ctx, row, {
      running: pass.again,
      again: false,
      againFull: false,
      at: now,
    });
    return { again: pass.again, full: pass.again && pass.againFull === true };
  },
});

/**
 * Pick the next mirror provider to hand a member, given their (transient,
 * never-stored) country and the providers they've already tried. Ordering:
 * country-matched first, then global (no countryCodes), each by ascending
 * priority; providers scoped to OTHER countries only are excluded. Returns the
 * provider name (the caller re-resolves the secret via listActiveWithSecret to
 * upload) or null when none remain.
 */
export const selectNextProvider = internalQuery({
  args: { countryCode: v.union(v.string(), v.null()), tried: v.array(v.string()) },
  handler: async (ctx, { countryCode, tried }): Promise<{ name: string } | null> => {
    const triedSet = new Set(tried);
    const cc = countryCode?.trim().toUpperCase() || null;
    const active = (
      await ctx.db
        .query('mirrorProviders')
        .withIndex('by_active', (q) => q.eq('isActive', true))
        .collect()
    ).filter((p) => !triedSet.has(p.name) && p.removing !== true);
    const rank = (p: Doc<'mirrorProviders'>): number => {
      const codes = p.countryCodes ?? [];
      if (cc && codes.includes(cc)) return 0; // preferred for this country
      if (codes.length === 0) return 1; // global fallback
      return 2; // scoped to other countries only — not eligible
    };
    const chosen = active
      .filter((p) => rank(p) < 2)
      .sort((a, b) => rank(a) - rank(b) || a.priority - b.priority)[0];
    return chosen ? { name: chosen.name } : null;
  },
});

// --- admin CMS (masked; the only caller is the admin-gated HTTP layer) --------

export const listForAdmin = internalQuery({
  args: {},
  handler: async (ctx) => {
    const rows = await ctx.db.query('mirrorProviders').collect();
    const sorted = rows.sort((a, b) => a.priority - b.priority);
    return { providers: await Promise.all(sorted.map((r) => mapProviderAdmin(ctx.db, r))) };
  },
});

export const create = internalMutation({
  args: {
    name: v.string(),
    endpoint: v.string(),
    bucket: v.string(),
    publicUrl: v.string(),
    region: v.optional(v.string()),
    accessKeyId: v.string(),
    secretAccessKey: v.string(),
    countryCodes: v.optional(v.array(v.string())),
    isActive: v.optional(v.boolean()),
    priority: v.optional(v.number()),
    actorAdminId: v.optional(v.id('adminUsers')),
  },
  handler: async (ctx, a) => {
    const name = a.name.trim();
    if (!name)
      throw new ConvexError({ code: 'validation', message: 'A provider name is required' });
    const clash = await ctx.db
      .query('mirrorProviders')
      .withIndex('by_name', (q) => q.eq('name', name))
      .unique();
    if (clash) {
      throw new ConvexError({
        code: 'validation',
        message: `A mirror provider named "${name}" already exists`,
      });
    }
    if (!a.endpoint || !a.bucket || !a.publicUrl || !a.accessKeyId || !a.secretAccessKey) {
      throw new ConvexError({
        code: 'validation',
        message: 'endpoint, bucket, public URL, access key ID and secret are all required',
      });
    }
    checkProviderUrls(a.endpoint, a.publicUrl);
    const id = await ctx.db.insert('mirrorProviders', {
      name,
      endpoint: a.endpoint,
      bucket: a.bucket,
      publicUrl: a.publicUrl,
      region: a.region?.trim() || 'us-east-1',
      accessKeyId: a.accessKeyId,
      secretAccessKey: a.secretAccessKey,
      countryCodes: normalizeCountryCodes(a.countryCodes),
      isActive: a.isActive ?? true,
      priority: a.priority ?? 0,
      updatedAt: Date.now(),
    });
    await writeAuditLog(ctx, {
      actorType: 'admin',
      actorId: a.actorAdminId ?? undefined,
      action: 'admin.mirror_provider.create',
      targetType: 'mirror_provider',
      targetId: id,
      payload: { name },
    });
    return mapProviderAdmin(ctx.db, (await ctx.db.get(id))!);
  },
});

/**
 * Idempotent provider upsert addressed by name (IaC / declarative config).
 * Mirrors upsertBackendServerBySlug / upsertTierBySlug: MISSING → create (all
 * credentials required); EXISTING → patch (reuses update()'s keep-secret-on-blank
 * merge, so a converge that omits the secret never wipes it). The secret is
 * never returned, logged, or audited.
 */
export const upsertByName = internalMutation({
  args: {
    name: v.string(),
    endpoint: v.optional(v.string()),
    bucket: v.optional(v.string()),
    publicUrl: v.optional(v.string()),
    region: v.optional(v.string()),
    accessKeyId: v.optional(v.string()),
    secretAccessKey: v.optional(v.string()),
    countryCodes: v.optional(v.array(v.string())),
    isActive: v.optional(v.boolean()),
    priority: v.optional(v.number()),
    actorAdminId: v.optional(v.id('adminUsers')),
  },
  handler: async (ctx, a) => {
    const name = a.name.trim();
    if (!name)
      throw new ConvexError({ code: 'validation', message: 'A provider name is required' });
    const existing = await ctx.db
      .query('mirrorProviders')
      .withIndex('by_name', (q) => q.eq('name', name))
      .unique();

    if (!existing) {
      // CREATE — all credentials required (mirrors create()).
      if (!a.endpoint || !a.bucket || !a.publicUrl || !a.accessKeyId || !a.secretAccessKey) {
        throw new ConvexError({
          code: 'validation',
          message:
            'A new mirror provider needs endpoint, bucket, public URL, access key ID and secret',
        });
      }
      checkProviderUrls(a.endpoint, a.publicUrl);
      const id = await ctx.db.insert('mirrorProviders', {
        name,
        endpoint: a.endpoint,
        bucket: a.bucket,
        publicUrl: a.publicUrl,
        region: a.region?.trim() || 'us-east-1',
        accessKeyId: a.accessKeyId,
        secretAccessKey: a.secretAccessKey,
        countryCodes: normalizeCountryCodes(a.countryCodes),
        isActive: a.isActive ?? true,
        priority: a.priority ?? 0,
        updatedAt: Date.now(),
      });
      await writeAuditLog(ctx, {
        actorType: 'admin',
        actorId: a.actorAdminId ?? undefined,
        action: 'admin.mirror_provider.upsert',
        targetType: 'mirror_provider',
        targetId: id,
        payload: { name, created: true },
      });
      return { ...(await mapProviderAdmin(ctx.db, (await ctx.db.get(id))!)), created: true };
    }

    // UPDATE — patch provided fields; blank/absent secret keeps the stored one.
    if (existing.removing) throw removingError();
    const fields: Partial<Doc<'mirrorProviders'>> = { updatedAt: Date.now() };
    if (a.endpoint !== undefined && a.endpoint !== '') fields.endpoint = a.endpoint;
    if (a.bucket !== undefined && a.bucket !== '') fields.bucket = a.bucket;
    if (a.publicUrl !== undefined && a.publicUrl !== '') fields.publicUrl = a.publicUrl;
    checkProviderUrls(
      (fields.endpoint as string | undefined) ?? existing.endpoint,
      (fields.publicUrl as string | undefined) ?? existing.publicUrl,
    );
    if (a.region !== undefined && a.region.trim() !== '') fields.region = a.region.trim();
    if (a.accessKeyId !== undefined && a.accessKeyId !== '') fields.accessKeyId = a.accessKeyId;
    if (a.secretAccessKey !== undefined && a.secretAccessKey !== '')
      fields.secretAccessKey = a.secretAccessKey;
    if (a.countryCodes !== undefined) fields.countryCodes = normalizeCountryCodes(a.countryCodes);
    if (a.isActive !== undefined) fields.isActive = a.isActive;
    if (a.priority !== undefined) fields.priority = a.priority;
    await ctx.db.patch(existing._id, fields);
    await writeAuditLog(ctx, {
      actorType: 'admin',
      actorId: a.actorAdminId ?? undefined,
      action: 'admin.mirror_provider.upsert',
      targetType: 'mirror_provider',
      targetId: existing._id,
      payload: { name, created: false },
    });
    return {
      ...(await mapProviderAdmin(ctx.db, (await ctx.db.get(existing._id))!)),
      created: false,
    };
  },
});

export const update = internalMutation({
  args: {
    id: v.id('mirrorProviders'),
    name: v.optional(v.string()),
    endpoint: v.optional(v.string()),
    bucket: v.optional(v.string()),
    publicUrl: v.optional(v.string()),
    region: v.optional(v.string()),
    accessKeyId: v.optional(v.string()),
    // Write-only: a blank/absent secret keeps the stored one (the UI never
    // round-trips it), so editing other fields can't wipe the credential.
    secretAccessKey: v.optional(v.string()),
    countryCodes: v.optional(v.array(v.string())),
    isActive: v.optional(v.boolean()),
    priority: v.optional(v.number()),
    actorAdminId: v.optional(v.id('adminUsers')),
  },
  handler: async (ctx, { id, actorAdminId, ...patch }) => {
    const existing = await ctx.db.get(id);
    if (!existing)
      throw new ConvexError({ code: 'not_found', message: 'Mirror provider not found' });
    if (existing.removing) throw removingError();

    const fields: Partial<Doc<'mirrorProviders'>> = { updatedAt: Date.now() };
    if (patch.name !== undefined) {
      const name = patch.name.trim();
      if (!name)
        throw new ConvexError({ code: 'validation', message: 'A provider name is required' });
      if (name !== existing.name) {
        await assertRenamable(ctx.db, existing.name);
        const clash = await ctx.db
          .query('mirrorProviders')
          .withIndex('by_name', (q) => q.eq('name', name))
          .unique();
        if (clash) {
          throw new ConvexError({
            code: 'validation',
            message: `A mirror provider named "${name}" already exists`,
          });
        }
      }
      fields.name = name;
    }
    if (patch.endpoint !== undefined && patch.endpoint !== '') fields.endpoint = patch.endpoint;
    if (patch.bucket !== undefined && patch.bucket !== '') fields.bucket = patch.bucket;
    if (patch.publicUrl !== undefined && patch.publicUrl !== '') fields.publicUrl = patch.publicUrl;
    checkProviderUrls(
      (fields.endpoint as string | undefined) ?? existing.endpoint,
      (fields.publicUrl as string | undefined) ?? existing.publicUrl,
    );
    if (patch.region !== undefined && patch.region.trim() !== '')
      fields.region = patch.region.trim();
    if (patch.accessKeyId !== undefined && patch.accessKeyId !== '') {
      fields.accessKeyId = patch.accessKeyId;
    }
    // Only overwrite the secret when the admin actually retyped one.
    if (patch.secretAccessKey !== undefined && patch.secretAccessKey !== '') {
      fields.secretAccessKey = patch.secretAccessKey;
    }
    if (patch.countryCodes !== undefined) {
      fields.countryCodes = normalizeCountryCodes(patch.countryCodes);
    }
    if (patch.isActive !== undefined) fields.isActive = patch.isActive;
    if (patch.priority !== undefined) fields.priority = patch.priority;

    await ctx.db.patch(id, fields);
    await writeAuditLog(ctx, {
      actorType: 'admin',
      actorId: actorAdminId ?? undefined,
      action: 'admin.mirror_provider.update',
      targetType: 'mirror_provider',
      targetId: id,
      payload: { name: (fields.name as string | undefined) ?? existing.name },
    });
    return mapProviderAdmin(ctx.db, (await ctx.db.get(id))!);
  },
});

const removingError = () =>
  new ConvexError({
    code: 'validation',
    message: 'This provider is being removed: its mirrors are being withdrawn.',
  });

/**
 * Remove a provider. One that holds no member mirror goes at once. One that
 * does is deactivated and marked `removing`, and its mirrors are withdrawn
 * first (storage.ts `withdrawProviderMirrors`: each object deleted from the
 * bucket, each member's entry dropped, so the member may ask for another);
 * the row goes when the last one is. Its objects never stay behind serving a
 * member's config from a bucket FCP no longer looks after.
 */
export const remove = internalMutation({
  args: { id: v.id('mirrorProviders'), actorAdminId: v.optional(v.id('adminUsers')) },
  handler: async (ctx, { id, actorAdminId }) => {
    const row = await ctx.db.get(id);
    if (!row) return { ok: true as const, removing: false };
    const seeded = !!(await ctx.db
      .query('appState')
      .withIndex('by_key', (q) => q.eq('key', 'mirror-copies:seeded'))
      .unique());
    const held = await copiesOnProvider(ctx.db, row.name, 1);
    // An open record naming it (a failed delete awaiting its retry, an upload
    // being repaired) needs its credentials too.
    const withdrawing = !seeded || held.count > 0 || (await openRecordsName(ctx.db, row.name));
    if (withdrawing) {
      if (!row.removing) {
        await ctx.db.patch(id, { removing: true, isActive: false, updatedAt: Date.now() });
        await ctx.scheduler.runAfter(0, internal.storage.withdrawProviderMirrors, {
          providerId: id,
        });
      }
    } else {
      await ctx.db.delete(id);
    }
    await writeAuditLog(ctx, {
      actorType: 'admin',
      actorId: actorAdminId ?? undefined,
      action: 'admin.mirror_provider.delete',
      targetType: 'mirror_provider',
      targetId: id,
      payload: { name: row.name, withdrawing },
    });
    return { ok: true as const, removing: withdrawing };
  },
});

/** The provider row of a withdrawal (with its secret: its objects are deleted with it). */
export const removalTarget = internalQuery({
  args: { providerId: v.id('mirrorProviders') },
  handler: async (ctx, { providerId }): Promise<MirrorProvider | null> => {
    const row = await ctx.db.get(providerId);
    return row && row.removing ? toProvider(row) : null;
  },
});

/**
 * The withdrawal is done: the last copy on the provider is gone and no open
 * record names it any more, so the row goes.
 */
export const finishRemoval = internalMutation({
  args: { providerId: v.id('mirrorProviders'), withdrawn: v.number() },
  handler: async (ctx, { providerId, withdrawn }) => {
    const row = await ctx.db.get(providerId);
    // Already removed (another run of this removal finished first) or no longer
    // being removed: nothing is left for this run to wait on.
    if (!row || !row.removing) return { removed: false, over: true };
    if ((await copiesOnProvider(ctx.db, row.name, 1)).count > 0) return { removed: false };
    if (await openRecordsName(ctx.db, row.name)) return { removed: false };
    await ctx.db.delete(providerId);
    await writeAuditLog(ctx, {
      actorType: 'system',
      action: 'mirror_provider.withdrawn',
      targetType: 'mirror_provider',
      targetId: providerId,
      payload: { name: row.name, mirrors: withdrawn },
    });
    return { removed: true };
  },
});
