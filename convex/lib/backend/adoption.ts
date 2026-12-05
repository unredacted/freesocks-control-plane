/**
 * An adopted node's record (docs/servers.md "Adopting a backend") carries two
 * different facts, and a node handed to the node role ("Handing an adopted
 * node to the node role") keeps only one of them:
 *
 *  - WHO RUNS THE MACHINE: nobody FCP knows. The role is refused for it, its
 *    firewall is confirmed by an admin, it gets no egress, no settings
 *    change. Read from `adopted` itself: cleared once the role takes the
 *    machine over.
 *  - WHAT IT CAME WITH: every transport it served, its recorded addresses
 *    under the operator's remarks (never one per server name), the port moves
 *    they follow, and an edge FCP does not run. Read through `adoptionOf`,
 *    which a takeover keeps (`takenOver`), so the role taking the machine over
 *    rewrites none of what members hold.
 */
export interface AdoptionRecord {
  at: number;
  externallyFronted: boolean;
  activeInboundUuids?: string[];
  portMoves?: { inboundUuid: string; from: number; to: number }[];
}

/** What the node came with when it was adopted, whoever runs its machine now (null: FCP made it). */
export function adoptionOf(intent: {
  adopted?: AdoptionRecord;
  takenOver?: AdoptionRecord & { takenOverAt: number };
}): AdoptionRecord | null {
  return intent.adopted ?? intent.takenOver ?? null;
}
