/**
 * Request bodies of the server-management routes (`/api/v1/admin/servers/*`) and
 * the node role's reports, apart from `servers.ts` (which re-exports them): the
 * backend's HTTP router validates with these, and importing `servers.ts` itself
 * would build its view schemas on every HTTP request (docs/convex-self-hosting.md
 * "Module weight").
 */
import { z } from 'zod';

export const EgressBackendState = z.enum(['off', 'provision', 'active']);
export type EgressBackendState = z.infer<typeof EgressBackendState>;

/** `PATCH …/servers/config/egress`: any subset; rules one per entry (`domain:` / `full:`). */
export const EgressConfigPatch = z
  .object({
    rules: z.array(z.string().max(300)).max(400).optional(),
    dropQuic: z.boolean().optional(),
    probeUrl: z.string().max(256).optional(),
  })
  .strict();
export type EgressConfigPatch = z.infer<typeof EgressConfigPatch>;

/** `PATCH …/servers/config/egress/backends/{id}`. */
export const EgressBackendStatePatch = z
  .object({ state: EgressBackendState, acknowledgeUnverified: z.boolean().optional() })
  .strict();
export type EgressBackendStatePatch = z.infer<typeof EgressBackendStatePatch>;

export const ResolverBackendState = z.enum(['off', 'active']);
export type ResolverBackendState = z.infer<typeof ResolverBackendState>;

/** `PATCH …/servers/config/resolver/backends/{id}` (docs/servers.md "The node-local DNS resolver"). */
export const ResolverBackendStatePatch = z
  .object({
    state: ResolverBackendState,
    /** Off without the drain, or end one now: the node rule is stripped at once. */
    immediately: z.boolean().optional(),
  })
  .strict();
export type ResolverBackendStatePatch = z.infer<typeof ResolverBackendStatePatch>;

export const AddressWrite = z.object({
  remark: z.string(),
  address: z.string(),
  port: z.number(),
  transportUuid: z.string(),
  sni: z.string().nullable().optional(),
  host: z.string().nullable().optional(),
  path: z.string().nullable().optional(),
  alpn: z.string().nullable().optional(),
  fingerprint: z.string().nullable().optional(),
  securityLayer: z.string().nullable().optional(),
  isDisabled: z.boolean().optional(),
  isHidden: z.boolean().optional(),
  tag: z.string().nullable().optional(),
  nodeUuids: z.array(z.string()).optional(),
  restore: z.boolean().optional(),
});
export type AddressWrite = z.infer<typeof AddressWrite>;

/**
 * The catalogue a new transport is made from. A REALITY template names its
 * server-name family; the preview answers it with the family's target and
 * usable names filled in, and the apply takes that back verbatim.
 */
export const TransportTemplateOp = z.discriminatedUnion('kind', [
  z.object({
    kind: z.enum(['reality', 'xhttp-reality']),
    port: z.number().int(),
    familySlug: z.string().min(1).max(40).optional(),
    target: z.string().optional(),
    serverNames: z.array(z.string()).optional(),
    acceptProxyProtocol: z.boolean().optional(),
  }),
  /**
   * A loopback WebSocket transport. `encrypted`: it runs VLESS Encryption
   * inside the stream (docs/backends.md), with a server key made in the attempt;
   * such a transport is added beside a mode's plain one as its encrypted twin.
   */
  z.object({
    kind: z.literal('ws'),
    port: z.number().int(),
    path: z.string(),
    encrypted: z.literal(true).optional(),
  }),
  /**
   * Hysteria 2 (QUIC, UDP 443) on a direct node: the one server name its
   * self-signed certificate is made for; Salamander obfuscation off by default.
   */
  z.object({
    kind: z.literal('hysteria'),
    port: z.number().int(),
    serverName: z.string().min(1).max(253),
    salamander: z.boolean().default(false),
  }),
]);
export type TransportTemplateOp = z.infer<typeof TransportTemplateOp>;

export const ProfilePatchOp = z.discriminatedUnion('op', [
  z.object({
    op: z.literal('setRealityServerNames'),
    transportTag: z.string(),
    names: z.array(z.string()),
  }),
  z.object({ op: z.literal('setRealityTarget'), transportTag: z.string(), target: z.string() }),
  /** Move a transport to another port. Staged until the nodes' firewalls let it in. */
  z.object({ op: z.literal('setInboundPort'), transportTag: z.string(), port: z.number().int() }),
  /** Add a transport made from a template. No node serves it until one is assigned to it. */
  z.object({
    op: z.literal('addInboundFromTemplate'),
    transportTag: z.string(),
    template: TransportTemplateOp,
  }),
]);
export type ProfilePatchOp = z.infer<typeof ProfilePatchOp>;

/** `PATCH …/addresses/{uuid}`: every field optional (a `transportUuid` moves the address). */
export const AddressPatch = AddressWrite.omit({ restore: true }).partial();
export type AddressPatch = z.infer<typeof AddressPatch>;

/** `POST …/modeGroups` (create) and, all optional, `PATCH …/modeGroups/{uuid}`. */
export const ModeGroupWrite = z.object({
  name: z.string(),
  transportUuids: z.array(z.string()),
  restore: z.boolean().optional(),
});
export type ModeGroupWrite = z.infer<typeof ModeGroupWrite>;

export const ModeGroupPatch = ModeGroupWrite.omit({ restore: true }).partial();
export type ModeGroupPatch = z.infer<typeof ModeGroupPatch>;

/** `POST …/profiles/{uuid}/preview`. */
export const ProfilePatchPreviewRequest = z.object({ ops: z.array(ProfilePatchOp) });

/**
 * `POST …/profiles/{uuid}/apply` (and `…/port-change`): what the preview
 * answered, verbatim. `expectedToken` is null only for a new REALITY transport,
 * whose key is made in the attempt.
 */
export const ProfilePatchApply = z.object({
  ops: z.array(ProfilePatchOp),
  baseToken: z.string(),
  expectedToken: z.string().nullable(),
  transportUuids: z.record(z.string(), z.string()),
  unmanaged: z.enum(['hold', 'acknowledge']).optional(),
});
export type ProfilePatchApply = z.infer<typeof ProfilePatchApply>;

/**
 * The IP protocol a firewall opening is for. TCP and UDP are separate port
 * spaces: `443/udp` (a QUIC transport such as Hysteria 2) is not `443/tcp`.
 */
export const FirewallProtocol = z.enum(['tcp', 'udp']);
export type FirewallProtocol = z.infer<typeof FirewallProtocol>;

/** Who confirms that a node's firewall lets a port in: the node role, or an admin. */
export const FirewallConfirmer = z.enum(['role', 'operator']);
export type FirewallConfirmer = z.infer<typeof FirewallConfirmer>;

/** `POST …/port-changes/{id}/acknowledge`: an admin confirms nodes no role reports for. */
export const PortChangeAcknowledge = z.object({ nodeNames: z.array(z.string()).min(1).max(200) });

/** `POST {slug}/nodes/{uuid}/rename`. */
export const NodeRenameRequest = z.object({ name: z.string() });

/** How a mode's transport reaches members. */
export const ModeTransport = z.enum(['reality', 'xhttp-reality', 'ws', 'hysteria']);
export type ModeTransport = z.infer<typeof ModeTransport>;

export const ModeFronting = z.enum(['direct', 'edge-l4', 'edge-l7']);
export type ModeFronting = z.infer<typeof ModeFronting>;

export const ModeShape = z.object({ transport: ModeTransport, fronting: ModeFronting });
export type ModeShape = z.infer<typeof ModeShape>;

/** A Hysteria 2 transport's settings: its certificate's server name, Salamander on or off. */
export const HysteriaModeSetup = z.object({
  serverName: z.string().min(1).max(253),
  salamander: z.boolean().default(false),
});
export type HysteriaModeSetup = z.infer<typeof HysteriaModeSetup>;

/**
 * One mode a backend is set up for: the connection mode it feeds, the group
 * name on the backend, its shape, and (REALITY transports) the server-name
 * family whose target and names its transport carries.
 */
export const ModeSetupInput = z.object({
  slug: z.string().min(1).max(40),
  name: z.string().regex(/^[A-Za-z0-9_-]{2,20}$/),
  shape: ModeShape,
  familySlug: z.string().min(1).max(40).optional(),
  /** Edge-fronted REALITY: the L4 forwarder prepends a PROXY-protocol header. */
  acceptProxyProtocol: z.boolean().default(false),
  /** The WebSocket transport's loopback path and port (Caddy proxies to it). */
  ws: z.object({ path: z.string().min(1), port: z.number().int().min(1024).max(65535) }).optional(),
  /** A Hysteria 2 transport: the server name its self-signed certificate is made for. */
  hysteria: HysteriaModeSetup.optional(),
});
export type ModeSetupInput = z.infer<typeof ModeSetupInput>;

/** What "Set up this backend" is asked for. Non-secret: names, shapes, families. */
export const BackendSetupInput = z.object({
  profileName: z.string().min(1).max(60).default('FreeSocks-Config'),
  modes: z.array(ModeSetupInput).min(1).max(12),
  /**
   * The DNS account and the one of its zones WebSocket nodes get their origin
   * names in; null = explicit hostnames per node. A request without `zoneId`
   * keeps the zone the setup has with that account, else the account's only one.
   */
  originDns: z
    .object({ accountId: z.string(), zoneId: z.string().min(1).max(64).optional() })
    .nullable()
    .default(null),
  /** A backend that already has nodes or addresses is taken over only when the operator says so (typed). */
  adopt: z.boolean().default(false),
});
export type BackendSetupInput = z.infer<typeof BackendSetupInput>;

/** Give a mode its encrypted twin (a transport already on the profile), or take it away. */
export const ModeTwinRequest = z.discriminatedUnion('action', [
  z.object({ action: z.literal('attach'), transportTag: z.string().min(2).max(40) }),
  z.object({ action: z.literal('detach') }),
]);
export type ModeTwinRequest = z.infer<typeof ModeTwinRequest>;

/**
 * `PUT {slug}/nodes/by-name/{name}`: the enrollment input (the mode, the
 * label) is taken once; the observations are taken on every run. The role
 * never sends FCP-owned machine settings.
 */
export const NodeRegistration = z.object({
  roleContractVersion: z.number().int().min(1),
  /** The connection mode this node serves (one per node); the machine shape follows from it. */
  mode: z.string().min(1).max(40),
  label: z.string().min(1).max(63).optional(),
  /**
   * The machine's own name (the role sends its inventory host name), shown to
   * operators next to the node. Never member-facing. A value that is not a
   * plain host name is ignored, not refused.
   */
  // `.catch`: an unusable value (too long, not a string) reads as absent instead
  // of failing the whole registration.
  machineName: z.string().max(253).optional().catch(undefined),
  observed: z.object({
    management: z.object({ address: z.string().min(2), port: z.number().int().min(1).max(65535) }),
    publicIps: z.object({ v4: z.string().optional(), v6: z.string().optional() }).default({}),
    capabilities: z
      .object({ caddy: z.boolean().default(false), ipv6: z.boolean().default(false) })
      .default({ caddy: false, ipv6: false }),
  }),
});
export type NodeRegistration = z.infer<typeof NodeRegistration>;

export const NodeAppliedReport = z.object({
  appliedRevision: z.number().int().min(1),
  caddy: z.object({ certificateReady: z.boolean().optional() }).optional(),
  nodeStarted: z.boolean(),
  /**
   * The ports the node's firewall lets in for FCP after this run (every port the
   * node's view listed, once opened), each with the protocol it was opened for.
   * Confirms the pending port changes of this node whose (port, protocol) is
   * listed: `443/tcp` never confirms `443/udp`. A port without a protocol is
   * TCP. A role that omits `firewall` confirms nothing.
   */
  firewall: z
    .object({
      ports: z
        .array(
          z.object({
            port: z.number().int().min(1).max(65535),
            protocol: FirewallProtocol.default('tcp'),
          }),
        )
        .max(64),
    })
    .optional(),
  /**
   * The local Cloudflare WARP proxy (docs/servers.md "Egress routes"), when the
   * bootstrap answer asked for one: `ready` = it answered through the tunnel on
   * `port` during this run. Absent: the run did not handle it.
   */
  egressWarp: z.object({ ready: z.boolean(), port: z.number().int().min(1).max(65535) }).optional(),
  /**
   * The node-local DNS resolver (docs/servers.md "The node-local DNS
   * resolver"): `ready` = unbound ran on loopback only and answered during
   * this run, on `port` (53). Absent: the run did not handle it.
   */
  nodeResolver: z
    .object({ ready: z.boolean(), port: z.number().int().min(1).max(65535) })
    .optional(),
  /**
   * The cover-site router ports nothing listens on after this run (FCP's
   * reserved loopback range): a router binds on every node of its profile.
   */
  routerPortsFree: z.array(z.number().int().min(1).max(65535)).max(200).optional(),
});
export type NodeAppliedReport = z.infer<typeof NodeAppliedReport>;

/** `POST {slug}/nodes/intents/{id}/extra-mode`: add, confirm the firewall of, or remove an extra mode. */
export const ExtraModeRequest = z.object({
  mode: z.string().min(1).max(40),
  action: z.enum(['add', 'firewall-confirmed', 'remove']),
});
export type ExtraModeRequest = z.infer<typeof ExtraModeRequest>;

/** `POST {slug}/nodes/{intentId}/hand-to-role`: hand an adopted node to the node role (`DELETE` cancels). */
export const NodeHandToRoleRequest = z.object({
  /** The inventory host the role will run on. */
  machineName: z
    .string()
    .trim()
    .regex(/^[A-Za-z0-9._-]{1,253}$/),
});
export type NodeHandToRoleRequest = z.infer<typeof NodeHandToRoleRequest>;

/**
 * `POST {slug}/nodes/enroll-codes`: a one-line installer code for a new node
 * (docs/servers.md "Installing a node with one line"). The server checks the name,
 * the mode and that an email goes only with a WebSocket mode.
 */
export const NodeEnrollCodeRequest = z.object({
  mode: z.string().trim().min(1).max(64),
  name: z.string().trim().min(1).max(64),
  acmeEmail: z.string().trim().max(254).optional(),
  publicAddress: z.string().trim().max(64).optional(),
});
export type NodeEnrollCodeRequest = z.infer<typeof NodeEnrollCodeRequest>;

/** `POST {slug}/nodes/intents/{id}/encrypted-twin`: serve the mode's encrypted twin on this node, or stop. */
export const NodeTwinRequest = z.object({ action: z.enum(['add', 'remove']) });
export type NodeTwinRequest = z.infer<typeof NodeTwinRequest>;

/** The isolated direct test link and the binding its confirmation must echo. */
export const DirectTestLink = z.object({
  /** The first name's link (`links[0]`). */
  link: z.string(),
  /**
   * One link per server name the node serves (an adopted node: per address it
   * was adopted with, each with the `endpoint` it dials): the tick covers all of them.
   */
  links: z.array(z.object({ sni: z.string(), link: z.string(), endpoint: z.string().optional() })),
  binding: z.object({
    intentId: z.string(),
    transportUuid: z.string(),
    endpoint: z.string(),
    machineRevision: z.number(),
    configRevision: z.string(),
    authRevision: z.string().nullable(),
    params: z.object({
      sni: z.string(),
      // Every name the links cover, in the transport's order.
      names: z.array(z.string()),
      fingerprint: z.string(),
      shortIdRef: z.number(),
      publicKey: z.string(),
    }),
    credentialRef: z.string(),
    issuedAt: z.string(),
  }),
});
export type DirectTestLink = z.infer<typeof DirectTestLink>;

/**
 * `POST …/confirm`: the binding the test link answered, echoed back. Its
 * output-only `intentId` and `issuedAt` are accepted and discarded (the path
 * names the node; the server recomputes everything else from live rows).
 */
export const DirectTestConfirm = z.object({
  binding: DirectTestLink.shape.binding.omit({ intentId: true, issuedAt: true }),
});

/** What a typed profile edit would do. Non-secret: names, targets, counts. */
export const ProfilePatchPreview = z.object({
  profileName: z.string(),
  baseToken: z.string(),
  /** Null when a new REALITY transport's key is made in the attempt: the token is known only then. */
  expectedToken: z.string().nullable(),
  changed: z.boolean(),
  changes: z.array(
    z.object({
      transportTag: z.string(),
      field: z.enum(['serverNames', 'target', 'port', 'transport']),
      before: z.union([z.array(z.string()), z.string(), z.number(), z.null()]),
      after: z.union([z.array(z.string()), z.string(), z.number()]),
    }),
  ),
  touchedTags: z.array(z.string()),
  transportUuids: z.record(z.string(), z.string()),
  ops: z.array(ProfilePatchOp),
  restartsNodes: z.array(z.string()),
  affectedRelays: z.array(
    z.object({
      relaySlug: z.string(),
      listenerKeys: z.array(z.string()),
      publishedEdges: z.number(),
    }),
  ),
  /**
   * A port change: the nodes whose firewall must let the new port in before
   * anything is sent, and who confirms each. Null for an edit that opens no port.
   */
  firewall: z
    .object({
      port: z.number(),
      protocol: FirewallProtocol.default('tcp'),
      nodes: z.array(
        z.object({
          name: z.string(),
          confirmedBy: FirewallConfirmer,
          /** False for a node FCP does not manage: it needs a treatment (`unmanaged`). */
          enrolled: z.boolean(),
        }),
      ),
    })
    .nullable()
    .default(null),
  /**
   * Addresses on a moved transport that FCP does not own: they keep the port
   * they name (a forwarder in front may map it), so they are listed, never moved.
   */
  otherAddresses: z
    .array(z.object({ remark: z.string(), address: z.string(), port: z.number() }))
    .default([]),
  /**
   * Addresses on a moved transport that move to the new port with their node:
   * an enrolled node's own, and an adopted node's recorded ones that name the
   * old port (one naming another port is a forwarder's mapping and keeps it).
   */
  movedAddresses: z
    .array(
      z.object({ node: z.string(), remark: z.string(), address: z.string(), port: z.number() }),
    )
    .default([]),
});
export type ProfilePatchPreview = z.infer<typeof ProfilePatchPreview>;
