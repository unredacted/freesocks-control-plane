/**
 * Request bodies of the SNI routes, apart from `sni.ts` (which re-exports them): the
 * backend's HTTP router validates with these, and importing `sni.ts` itself would
 * build its view schemas on every HTTP request (docs/convex-self-hosting.md
 * "Module weight").
 */
import { z } from 'zod';

/** `POST …/families/{slug}/bind`: bind a family to one REALITY transport of a backend. */
export const SniBindRequest = z.object({
  backendSlug: z.string(),
  transportTag: z.string(),
  /** The exact transport (a tag is unique per profile only). */
  transportUuid: z.string().optional(),
  /**
   * Take the names the transport lists now into the family: a transport whose
   * names were set by hand (a node FCP does not manage, an adopted node).
   */
  takeNames: z.boolean().optional(),
});
export type SniBindRequest = z.infer<typeof SniBindRequest>;

/** `POST sni/transports/manage`. */
export const SniManageRequest = z.object({
  backendSlug: z.string().min(1),
  transportUuid: z.string().min(1),
  /** Only work out the suggestions (the network); nothing is written. */
  dryRun: z.boolean().optional(),
  /** An existing family with the same target, instead of a new one. */
  family: z.string().min(1).optional(),
  network: z.string().min(1).nullable().optional(),
  label: z.string().max(80).optional(),
  requireH2: z.boolean().optional(),
  /** The node whose page asked: its place becomes an unplaced network's. */
  nodeUuid: z.string().min(1).optional(),
});
export type SniManageRequest = z.infer<typeof SniManageRequest>;
