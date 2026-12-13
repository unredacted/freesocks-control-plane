/**
 * Which connection modes deliver through the sealed account, shared by the
 * backend and the SPA. Kept apart from `connectionModes.ts` so the backend can
 * use it without building that file's zod schemas on every function call
 * (docs/convex-self-hosting.md "Module weight"). No zod here.
 */

/** These modes deliver configuration through the sealed account by default. */
export function requiresPrivateDelivery(
  style: string | undefined,
  family: string | null | undefined,
): boolean {
  return style === 'rawConfig' || family === 'privacy';
}
