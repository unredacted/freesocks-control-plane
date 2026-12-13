/**
 * Server-management constants the backend needs at run time, kept apart from
 * `servers.ts` so importing one does not build that file's zod schemas: Convex
 * evaluates a function's whole module graph on every call, so a backend import
 * of a schema-heavy contract costs CPU on every call (docs/convex-self-hosting.md
 * "Module weight"). No zod here.
 */

/**
 * How long a node FCP bootstrapped waits at `ready_to_wipe` for the node role's
 * own `wiped` ack before an admin may confirm the wipe instead (docs/servers.md
 * "Retirement"): the role's wipe run polls for that stage and acks within
 * minutes, so this only lets a machine that is gone (or was wiped by hand) close.
 */
export const WIPE_ACK_GRACE_MS = 30 * 60_000;
