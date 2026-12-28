/**
 * The code vocabularies the edges admin surface speaks (docs/edges.md
 * § "Operations"). Pure tuples, no zod: the server types its refusals,
 * blockers and attention items against these, and the CMS keeps one
 * `{ label, explain, fix? }` entry per code (src/client/lib/edgeCodes.ts, pinned
 * by a test so a new server code never renders as a bare identifier).
 */

/** The guided setup, in order. Every step is judged for ONE relay (or a draft). */
export const SETUP_STEP_IDS = [
  'origin',
  'account',
  'template',
  'relay',
  'edge',
  'qualification',
  'publish',
  'rendering',
  'automation',
] as const;
export type SetupStepId = (typeof SETUP_STEP_IDS)[number];

/**
 * done = satisfied; ready = the next thing to do, nothing blocks it;
 * blocked = something earlier or external must change first;
 * skipped = not applicable to this relay (manual origins skip rendering).
 */
export const SETUP_STEP_STATUSES = ['done', 'ready', 'blocked', 'skipped'] as const;
export type SetupStepStatus = (typeof SETUP_STEP_STATUSES)[number];

/** Blockers and warnings a setup step can carry (`subject` names the thing: a slug, an account, a listener key). */
export const SETUP_BLOCKER_CODES = [
  // origin
  'no_origin',
  'no_backend_server',
  'backend_unreachable',
  'backend_no_host_management',
  'backend_no_node_inventory',
  // account
  'no_provider_account',
  'no_compatible_account',
  'credentials_untested',
  'credentials_failed',
  'dns_account_missing',
  'zone_mode_unknown',
  'zone_websockets_off',
  // template
  'no_default_template',
  'template_invalid',
  // relay + listener
  'no_relay',
  'relay_deleting',
  'relay_without_listener',
  'listener_not_deployed',
  'listener_disabled',
  'needs_target',
  'needs_names',
  'no_udp_provider',
  'invalid_combination',
  'members_dark',
  // a warning: a REALITY listener refuses sing-box or Mihomo clients (subject = listener key)
  'reality_refuses_clients',
  // publish (a guided relay whose binding is claimed at go-live)
  'binding_deferred',
  // first edge
  'no_edge',
  'rotation_running',
  'account_budget_exhausted',
  'account_capacity_reached',
  'provision_failed',
  // qualification
  'account_unqualified',
  'qualification_stale',
  'qualification_credential_missing',
  'credential_unsupported',
  'front_unqualified',
  'front_failed',
  // publish
  'pool_empty',
  'quarantined',
  'hosts_operator_managed',
  'no_publishable_edge',
  // rendering
  'render_disabled',
  'relay_disabled',
  // no app family can carry any live listener of the origin, so nothing is sampled
  'no_family_carries',
  'preview_not_applied',
  'entry_mismatch',
  'mirrors_unvalidated',
  // automation
  'probes_disabled',
  'probe_sources_none',
  'probe_countries_none',
  'edge_layer_disabled',
  'auto_rotate_off',
  'l7_auto_select_blocked',
] as const;
export type SetupBlockerCode = (typeof SETUP_BLOCKER_CODES)[number];

/** Operations a preflight can dry-run (the operation it predicts shares the validator). */
export const PREFLIGHT_KINDS = ['provision', 'publish', 'replace', 'test-provision'] as const;
export type PreflightKind = (typeof PREFLIGHT_KINDS)[number];

/**
 * Refusals `startRotation` throws (as `edge.<code>`), `checkPublishable`
 * verdicts, selection failures, and the plan-phase refusals that need no
 * adapter. Preflight returns them all; a start throws the first.
 */
export const PREFLIGHT_BLOCKER_CODES = [
  // start guards
  'maintenance',
  'not_found',
  'quarantined',
  'deleting',
  'busy',
  'auto_rotate_disabled',
  'concurrency',
  'target_not_published',
  'hosts_operator_managed',
  'cooldown',
  'daily_cap',
  'listener_not_found',
  'panel_op_running',
  'listener_unusable',
  'l7_auto_select_disabled',
  'l7_replacement_cap',
  'validation',
  // publishability (checkPublishable)
  'edge_not_active',
  'already_published',
  'no_address',
  'listener_retired',
  'listener_not_deployed',
  'listener_disabled',
  'listener_no_active_name',
  'provider_mismatch',
  'transport_not_carried',
  'protocol_not_carried',
  'layer_mismatch',
  'origin_tls_mismatch',
  'front_unqualified',
  'front_stale',
  'front_failed',
  'account_mismatch',
  'unverified_endpoint',
  'edge_unhealthy',
  // replace: no tested spare on the listener (L4), or (FCP's own client check on)
  // no location assigned to the node
  'no_verified_spare',
  'no_assigned_location',
  // automatic replace: held for the transport, or a replacement blocked again soon,
  // or paused for some countries (a new name was blocked there before use), or
  // the CDN refused outright there (its reference site fails too)
  'auto_replace_held',
  // every address in use blocked alike, and a new one was blocked too: it waits a day
  'transport_blocked',
  'replacement_reblocked',
  'fresh_name_blocked',
  'cdn_refused',
  // a front's whole domain refused in every country the start answers to, and no
  // spare or zone under another domain to take (lib/edges/probes/baseDomain.ts)
  'domain_blocked',
  // selection
  'no_compatible_listener',
  'no_compatible_layer',
  'no_account_for_layer',
  'no_account_for_provider',
  'no_qualified_account',
  'accounts_exhausted',
  // automatic selection: what it would pick is a location whose provider just refused
  // to create an address for this node (`relays.refusedLocations`)
  'locations_refused',
  'account_not_found',
  'account_disabled',
  'account_untested',
  'account_incompatible',
  // a DNS account named while it is set to DNS only
  'dns_account_not_fronting',
  'account_budget_exhausted',
  'account_capacity_reached',
  'template_not_found',
  'template_invalid',
  // plan phase (no adapter call)
  'dns_account_missing',
  'dns_account_disabled',
  'dns_zone_missing',
  'origin_transport_missing',
  'zone_mode_unknown',
  // a provider whose fronts are named from a list the operator keeps: no name is left
  'hostname_pool_empty',
  // an L7 front's certificate cannot be had (L7_CERTIFICATE_CODES)
  'caa_forbids_ca',
  'shared_certificate_failed',
  'shared_certificate_ambiguous',
  // the fleet guards on an automatic rotation (lib/edges/fleet.ts)
  'fleet_brake',
  'fleet_daily_cap',
  // the open lane's own replacement budget is used up for today (docs/edges.md "Address
  // enumeration"); it never takes the node's or the fleet's caps
  'open_lane_budget',
  // a cut-over country's own addresses used today's replacement budget on the node
  // (docs/edges.md "A country on its own addresses"); never the node's or fleet's caps
  'audience_budget',
  // selection on an enrolled node: nothing fits the shape it was approved for
  'outside_approved_shape',
  // a load balancer for a WebSocket node's transport (lib/edges/websocketNode.ts)
  'l4_not_for_websocket',
  // a load balancer for an origin it cannot forward to: a private address, or a name
  // (lib/edges/ip.ts l4OriginProblem)
  'origin_not_public',
  'origin_not_ip',
  // a Scaleway location with no Project id whose API key's default project is unknown
  'project_unresolved',
  // a load balancer size that takes only the provider's own servers (lib/edges/sizeCheck.ts)
  'size_not_multicloud',
  // the account would pass its monthly spend cap (convex/edgePlans.ts, the budget guard)
  'account_spend_cap_reached',
  // the transport is scoped to a network (docs/edges.md "Networks"): the place, or the
  // edge's address, is not on it
  'off_network',
] as const;
export type PreflightBlockerCode = (typeof PREFLIGHT_BLOCKER_CODES)[number];

/**
 * Why an L7 front's certificate cannot be had, or what its issuance waits on
 * (docs/edges.md § "L7 edges"): the CAA preflight's refusal (the credential
 * test and planning), the codes a waiting issuance reports, mapped from the
 * provider's own authorization warnings, whose text is never kept, and an
 * account's shared certificate that failed to issue.
 */
export const L7_CERTIFICATE_CODES = [
  'caa_forbids_ca',
  'tls_caa_conflict',
  'tls_challenge_conflict',
  'tls_challenge_missing',
  'tls_authorization_failed',
  'tls_authorization_warning',
  'tls_failed',
  'shared_certificate_failed',
  // a shared certificate whose renewal is late: it expires within a week, or has
  'certificate_expiring',
  // the zone's wildcard is covered by a certificate the account would not order
  'shared_certificate_ambiguous',
  // a Cloudflare zone's edge certificate (`*.<zone>`) is still being issued, or none is on its way
  'edge_certificate_pending',
  'edge_certificate_missing',
  // a Fastly front's versionless domain has no TLS activation, so Fastly does not route its name
  'domain_not_activated',
  // a Project Shield site does not answer for the front's name with a valid certificate yet
  'hostname_not_served',
] as const;
export type L7CertificateCode = (typeof L7_CERTIFICATE_CODES)[number];

export function isL7CertificateCode(code: unknown): code is L7CertificateCode {
  return (L7_CERTIFICATE_CODES as readonly unknown[]).includes(code);
}

/**
 * What a new edge served by an agent on the node (capability `nodeAgent`,
 * LocalToNet) waits on once FCP has made it: the agent is not connected yet
 * (the operator has not run the node's command), or the provider has not given
 * the tunnel its public port or kept it. Kept on the edge as `waiting`, like a
 * certificate's; a provision that times out ends with the code.
 */
export const AGENT_WAIT_CODES = [
  'agent_not_connected',
  'port_not_assigned',
  'port_not_reserved',
] as const;
export type AgentWaitCode = (typeof AGENT_WAIT_CODES)[number];

export function isAgentWaitCode(code: unknown): code is AgentWaitCode {
  return (AGENT_WAIT_CODES as readonly unknown[]).includes(code);
}

/** Things that will not stop the operation but the operator should know. */
export const PREFLIGHT_WARNING_CODES = [
  'render_disabled',
  'edge_disabled',
  'probe_disabled',
  'mark_pepper_missing',
  'members_dark',
  'account_unqualified',
  'unpublished_result',
  'l7_manual_only',
] as const;
export type PreflightWarningCode = (typeof PREFLIGHT_WARNING_CODES)[number];

/**
 * Attention items. The server ranks them by its own list (`edgeOperator`
 * ATTENTION_RANK, pinned by a test to hold exactly these kinds); new kinds are
 * appended here.
 */
export const ATTENTION_KINDS = [
  'quarantine',
  'needs_operator',
  'host_unresolved',
  'members_dark',
  'direct_host_reappeared',
  'go_live_pending',
  'needs_test',
  'rotation_failed',
  'qualification_lapsed',
  'retest_needed',
  'block_suspected',
  'edge_unreachable',
  'pool_rebalance',
  'spare_untested',
  'pool_below_desired',
  'account_unqualified',
  'account_untested',
  'test_key_cleanup',
  'restore_in_progress',
  'maintenance_frozen',
  // Operations safety (docs/edges.md § "Operations safety").
  'fleet_brake',
  'fleet_rotation_cap',
  'rotation_stuck',
  'account_api_failing',
  'health_stale',
  'billable_idle',
  'delivery_refusals',
  'family_rule_disabled',
  'node_ready_to_protect',
  'node_awaiting_approval',
  'account_budget_unlimited',
  // A live node whose connection mode is turned off: no member can pick it.
  'node_mode_disabled',
  // Provider sets: a pick cooling after a burn; transports with no backup in another failure domain.
  'pick_cooling',
  'reduced_resilience',
  // Test block evidence is running on a test deployment (it can replace an edge for real).
  'block_simulated',
  // A probe source keeps giving no evidence (every country it alone covers reads "not known").
  'probe_source_failing',
  // Checks from each country: the country-wide guard holds new blocks there (an
  // outage or a probe problem, not a censor); a new address is blocked somewhere
  // before it was ever in use.
  'country_wide_failure',
  'new_edge_blocked_in',
  // An L7 front's certificate waits on something FCP cannot fix (a CAA record,
  // the validation record), or an account's shared certificate failed.
  'certificate_waiting',
  // A new tunnel waits for the agent on its node (capability `nodeAgent`): the
  // operator has not run the node's command yet (`AGENT_WAIT_CODES`).
  'agent_waiting',
  // A load balancer address's name FCP could not make, move or remove after its
  // tries (edgeNames.ts): its records may need removing by hand.
  'address_name_stuck',
  // The node's newest guided setup run failed and nothing replaced it (its sheet has Try again).
  'setup_run_failed',
  // Freedom modes only through edges: a node in a freedom mode's pool that is not behind a
  // live edge of its layer, so its freedom members are not handed it (`FREEDOM_WITHHELD_REASONS`).
  'freedom_node_withheld',
  // An account at its monthly spend cap: no new edge is created in it (docs/edges.md § "Plans and prices").
  'account_spend_cap',
  // A Host on a protected transport dials a front the operator built by hand (not the node,
  // not an edge): members no longer get it, so it can be deleted at its provider.
  'front_host_unused',
  // A protected REALITY transport refuses sing-box or Mihomo clients (no `minClientVer` on an
  // Xray that then refuses them, or bounds that leave them out; src/shared/contracts/realityClients.ts).
  'reality_refuses_clients',
  // An address in use on a transport scoped to a network is not on that network
  // (docs/edges.md "Networks").
  'edge_off_network',
  // FCP's own client check (docs/edges.md § "FCP's own client check"): a client family
  // that cannot get through an address in use; the check service not answering.
  'client_refused',
  'client_check_unavailable',
  // Replacing a blocked address without a spare: automatic replacement held for a
  // transport (a replacement blocked again soon after going into use); a protected
  // node with one address in use that wants more (no backup while a replacement
  // is made; a node set to one address is never raised).
  'auto_replace_held',
  'single_address',
  // Address lanes (docs/edges.md "Address enumeration"): a transport of a node with
  // lanes on has no open address in use, so its open members get nothing.
  'open_lane_empty',
  // A location whose provider refused, for good, to create one of a node's addresses
  // (a quota, a setting it rejects): the node's automatic work takes another location
  // for a while (`relays.refusedLocations`).
  'location_refused',
  // A family on a network, bound to a transport, holds fewer than three names that qualify:
  // the "blocked somewhere" last tier empties such a family fast (docs/edges.md "Finding names").
  'sni_family_thin',
  // An active address that a watched allowlist held and no longer holds (docs/edges.md
  // "Edge addresses against allowlists"), until a person says they saw it.
  'list_address_left',
  // A location meant for a country (docs/edges.md "Locations meant for a country") is
  // blocked there: members there are handed other addresses until another is picked.
  'meant_for_blocked',
  // A pick of a node's provider set holds fewer addresses of a transport than
  // its count asks for (docs/edges.md "Addresses per location"); the code says
  // what holds new ones back (`pick_cooling`, `locations_refused`,
  // `location_untrusted`, `account_spend_cap_reached`), none while upkeep can buy them.
  'location_short',
  // Addresses only for some countries (docs/edges.md): a transport whose only
  // addresses in use are contained, so members with no country get none
  // (critical); and contained addresses idle while ordering by country is off.
  'audience_only_left',
  'audience_idle',
  // A detector replacement's new CDN name was blocked in a country before anyone
  // received it: a network there refuses every name on that CDN, so automatic
  // replacement for that country pauses (`relays.autoReplaceHolds` with countries).
  'fresh_name_blocked',
  // A country refuses a CDN outright (the provider's reference site fails there
  // too, while other countries reach it), so automatic replacement there spends
  // no name (`relays.autoReplaceHolds` code `cdn_refused`).
  'cdn_refused',
  // A country on its own addresses (docs/edges.md "A country on its own addresses"): a
  // transport whose own addresses for it are all blocked there or cannot be handed out
  // (its members are on shared ones), and keys still on a body from before the cutover.
  'audience_pool_down',
  'audience_stale_keys',
  // A country's default picks wait on a node (docs/edges.md "A country's default picks"):
  // it needs the rendezvous walk, ordering by country, room in its pool or for more locations first.
  'country_defaults_waiting',
  // Every address in use is blocked in some countries and a new one was blocked there too
  // (docs/edges.md "When every address in use is blocked"): one is tried again a day later.
  'transport_blocked',
] as const;
export type AttentionKind = (typeof ATTENTION_KINDS)[number];

export const ATTENTION_SEVERITIES = ['critical', 'warning', 'info'] as const;
export type AttentionSeverity = (typeof ATTENTION_SEVERITIES)[number];

/** The one action an attention item offers (the CMS maps each to a route or a call). */
export const ATTENTION_ACTIONS = [
  'resolve_quarantine',
  'resolve_operator',
  'look_at_host',
  'open_setup',
  'open_relay',
  'open_edge',
  'open_account',
  'open_settings',
  'publish',
  'provision',
  'qualify_front',
  'rotate',
  'test_credentials',
  'verify_endpoint',
  'thaw',
  'rebalance',
  'require_edges',
  // An enrolled node: start protecting it (the protect sheet), or open its page under Servers.
  'protect_node',
  'open_node',
  // The admin Connection modes page (turn a mode on).
  'open_modes',
  // The Probes page (its sources and the checks from each country).
  'open_probes',
  // A guided setup run's sheet (its progress, and Try again when it failed).
  'open_run',
  // A family's page, to find more names for it (docs/edges.md "Finding names").
  'find_names',
] as const;
export type AttentionAction = (typeof ATTENTION_ACTIONS)[number];

/**
 * Why a node in a freedom mode's pool is withheld from that mode's members while freedom
 * modes are only served through edges (lib/edges/freedomDelivery.ts): FCP does not enroll it
 * and no edge covers it; it is enrolled and no edge covers it; an origin covers it but has no
 * live edge of the mode's layer; its mode is set up `direct` on its backend.
 */
export const FREEDOM_WITHHELD_REASONS = [
  'withheld_unmanaged',
  'withheld_unprotected',
  'withheld_no_edge',
  'withheld_direct_mode',
] as const;
export type FreedomWithheldReason = (typeof FREEDOM_WITHHELD_REASONS)[number];

/** Why a listener cannot be fronted by a layer (lib/edges/layers.ts). */
export const LAYER_EXCLUSION_CODES = [
  'protocol_not_http_transport',
  'l7_proof_unsupported',
  'host_header_rejected',
  'origin_plaintext',
  'no_server_names',
  'cert_not_public',
  'cert_name_uncovered',
  'no_udp_provider',
  'l4_not_for_websocket',
] as const;
export type LayerExclusionCode = (typeof LAYER_EXCLUSION_CODES)[number];

/** Why edge-required delivery answered 503 (edgeRender.ts / render.ts). */
export const DELIVERY_UNAVAILABLE_CODES = [
  'relay_missing',
  'relay_disabled',
  'render_disabled',
  'no_render_key',
  'empty_pool',
  'unsupported_format',
  // the backend served the client's app no connection at all: its template cannot carry the
  // node's protocol (a legacy Clash core has no VLESS). Not a fault of the fleet: counted, but
  // never what makes `delivery_refusals` critical
  'no_entries',
  'no_match',
  'ambiguous_match',
  'entry_mismatch',
  'leak_detected',
  // the node is not live; the policy moved during the render; the client's app family is off
  'node_gated',
  'policy_moved',
  'family_disabled',
  // the format's renderer could not rewrite the body for another reason
  'render_failed',
  // a freedom-family key at a node no live edge covers, while freedom modes are only served
  // through edges (`edge.freedom.edgesOnly`)
  'node_unprotected',
  // an open-lane member at a node with lanes on whose open addresses are all gone: never
  // handed a trusted one instead (docs/edges.md "Address enumeration")
  'open_lane_empty',
] as const;
export type DeliveryUnavailableCode = (typeof DELIVERY_UNAVAILABLE_CODES)[number];

/**
 * Answers the subscription route counts beside its refusals: `app_notice`, the
 * app got a notice config in place of a connection (its body held none and
 * the app is the reason, convex/lib/appNotice.ts). Counted like `no_entries`,
 * never what makes `delivery_refusals` critical.
 */
export const DELIVERY_NOTICE_CODES = ['app_notice'] as const;
export type DeliveryNoticeCode = (typeof DELIVERY_NOTICE_CODES)[number];

/**
 * Published-pool refusals and notices (`edge.<code>` on the wire): reserved
 * allocation (`pool_reserved`), a full pool, a rebalance with nothing to
 * unpublish, a pool raised at registration (`pool_raised`, a warning), the
 * coverage cap (`listener_cap`: a ninth deployed, enabled listener;
 * `pool_below_coverage`: `desiredPublished` lowered under the coverage-listener
 * count; `pool_follows_locations`: a node whose pool follows its locations
 * takes no count of its own), and the detector veto for a setup-owned relay.
 */
export const POOL_CODES = [
  'pool_full',
  'pool_reserved',
  'pool_raised',
  'listener_cap',
  'pool_below_coverage',
  'pool_follows_locations',
  'no_duplicate',
  'setup_owned',
  'not_live',
] as const;
export type PoolCode = (typeof POOL_CODES)[number];

/**
 * The restore workflow (`relays.restore`, convex/edgeRestore.ts): why it runs
 * and where it is. `cancel_setup` = a guided setup cancelled after publication
 * (relay retained, unbound); `release_requirement` = edge-required delivery
 * switched off (everything retained, re-activatable); `delete_relay` = a
 * `restore-direct` deletion of a guided relay (drained and removed at the end).
 */
export const RESTORE_PURPOSES = ['cancel_setup', 'release_requirement', 'delete_relay'] as const;
export type RestorePurpose = (typeof RESTORE_PURPOSES)[number];

export const RESTORE_PHASES = [
  'freeze',
  'settle',
  'verify_fcp_raw',
  'release_binding',
  'restore',
  'verify_direct',
  'finish',
] as const;
export type RestorePhase = (typeof RESTORE_PHASES)[number];

/** The direct-Host hide ledger's row states (`edgeHostHides.state`). */
export const HOST_HIDE_STATES = [
  'intended',
  'written',
  'confirmed',
  'unresolved',
  'released',
] as const;
export type HostHideState = (typeof HOST_HIDE_STATES)[number];

/**
 * Workflow refusals (`edge.<code>` on the wire): a second restore workflow, a
 * direct-Host hide or a pool / listener write while one runs.
 */
export const WORKFLOW_CODES = [
  'restore_in_progress',
  // guided setup runs: a reused relay whose node inbounds changed, a consent
  // withdrawal for a Host already hidden, an account switch after publication
  'plan_changed',
  'consent_withdrawn_hidden',
  'account_switch_late',
  // "Serve this node directly again" on a node whose members already get its direct address
  'not_edge_required',
  // "Protect again" (a re-protect run) on a node that is not live behind edges yet, or
  // that is not an enrolled node
  'reprotect_not_bound',
  'reprotect_not_enrolled',
  // ... served through more than one provider account, or with no room for the new addresses
  'reprotect_mixed_accounts',
  'reprotect_no_room',
  // provider sets: a pick switched after its addresses were published, a set
  // that leaves a transport uncovered or is too large, a removal that would uncover
  'pick_switch_late',
  'set_uncovered_listener',
  'set_too_large',
  'set_would_uncover',
] as const;
export type WorkflowCode = (typeof WORKFLOW_CODES)[number];

/**
 * The guided setup ("Autopilot") run stages, in order (convex/edgeSetupRuns.ts,
 * docs/edges.md § "Guided setup runs"). `try_it` is the per-endpoint operator
 * confirmation between verification and publication.
 */
export const SETUP_RUN_STAGES = [
  'prepare',
  'credential',
  'provision',
  'verify',
  'try_it',
  'publish',
  'hide_direct_hosts',
  'rehearse',
  'go_live',
  'done',
] as const;
export type SetupRunStage = (typeof SETUP_RUN_STAGES)[number];

/**
 * The machine's ten stages folded onto the four plain ones the operator sees
 * (`done` = 5, past the last). The one table both the CMS stage labels and the
 * server's origin status (`convex/lib/edges/originStatus.ts`) read, so a stage
 * never has two names: `publish` is where an enrolled node waits for its
 * go-live approval, so it belongs to "Going live" (4).
 */
export const SETUP_RUN_STAGE_STEP: Record<SetupRunStage, 1 | 2 | 3 | 4 | 5> = {
  prepare: 1,
  credential: 1,
  provision: 1,
  verify: 2,
  try_it: 3,
  publish: 4,
  hide_direct_hosts: 4,
  rehearse: 4,
  go_live: 4,
  done: 5,
};

/**
 * The most transports one guided run protects. A node with more frontable
 * transports is planned with `tooManyInbounds`; the operator then names up to
 * this many (`listenerKeys` on the plan and on the create).
 */
export const SETUP_RUN_MAX_LISTENERS = 8;

/**
 * running = a step is scheduled; waiting = a rotation / Host settle / probe
 * round is in flight; needs_you = an interruption (see `need`); done = live;
 * done_unbound = finished without the binding (the operator kept members on the
 * direct address); failed / cancelled = terminal, the relay stays setup-owned.
 */
export const SETUP_RUN_STATES = [
  'running',
  'waiting',
  'needs_you',
  'done',
  'done_unbound',
  'failed',
  'cancelled',
] as const;
export type SetupRunState = (typeof SETUP_RUN_STATES)[number];

/** Interruptions a run raises (`need.code`): one card, one sentence, one button each. */
export const SETUP_RUN_NEEDS = [
  'account_untested',
  'account_incompatible',
  'maintenance',
  'too_many_inbounds',
  'use_manual_setup',
  'choose_mode',
  'provider_failed',
  // FCP's own error stopped a step after its retries (a write conflict, a system error).
  'internal_error',
  'address_unreachable',
  'coverage_incomplete',
  'try_it',
  'review_changed',
  'hide_failed',
  'family_disabled',
  'rehearsal_failed',
  'quarantined',
  // The node behind the relay is enrolled and its activation is not approved (docs/servers.md).
  'node_not_approved',
  // A member body's backup sits in its main address's failure domain although another is on offer.
  'resilience_short',
  // Per-country checks: the new address's first round finds it blocked in a checked country.
  'blocked_in',
  // The origin's test account is used up and its reset failed: no test link or proof can use it.
  'test_account_used_up',
] as const;
export type SetupRunNeed = (typeof SETUP_RUN_NEEDS)[number];

/**
 * Why a provider account, or one of its locations, cannot be offered by the
 * setup plan (`accounts[].reasons`, `accounts[].locations[].reasons`).
 */
export const SETUP_ACCOUNT_REASONS = [
  'account_untested',
  'account_disabled',
  'layer_mismatch',
  // The account could carry a transport whose origin did not answer the probe,
  // or whose address the probe refuses outright (private, or none at all).
  'origin_unreachable',
  'origin_not_public',
  // A load balancer for a node whose origin is a private address (the
  // management address a panel lists for a node FCP does not manage), or a
  // name (a load balancer forwards to an IP address).
  'origin_private',
  'origin_name',
  'origin_port_not_carried',
  // A CDN whose front sends its own name to a node that answers only for its
  // own (lib/edges/layers.ts `frontHostAccepted`).
  'host_header_rejected',
  'account_capacity_reached',
  'account_budget_exhausted',
  'provider_mismatch',
  'dns_zone_missing',
  'no_location',
  'location_disabled',
  'location_capacity_reached',
  // The zone's CAA records do not let the account's certificate authority issue;
  // the account's shared wildcard certificate failed to issue.
  'caa_forbids_ca',
  'shared_certificate_failed',
  'shared_certificate_ambiguous',
  // an L7 location (edgeSetupPlan placeProblemOf): its zone, its DNS account
  'location_check_failed',
  'dns_account_missing',
  'dns_account_disabled',
  'zone_mode_unknown',
  // a provider whose fronts are named from a list the operator keeps: no name is left
  'hostname_pool_empty',
  // A load balancer offered for a WebSocket node (lib/edges/websocketNode.ts).
  'l4_not_for_websocket',
  // A Scaleway location with no Project id whose API key's default project is unknown.
  'project_unresolved',
  // A load balancer size there that takes only the provider's own servers (lib/edges/sizeCheck.ts).
  'size_not_multicloud',
  // The account is at (or these addresses would pass) its monthly spend cap (convex/edgePlans.ts).
  'account_spend_cap_reached',
  // A load balancer address of a transport no test link can be made for (a set problem).
  'test_link_unavailable',
  // Every transport it would carry is scoped to a network this place is not on
  // (docs/edges.md "Networks").
  'off_network',
  // A location only for some countries: a setup's address there would stay a
  // spare (it is never a transport's first one).
  'location_only_for_some_countries',
] as const;
export type SetupAccountReason = (typeof SETUP_ACCOUNT_REASONS)[number];

/**
 * Why a discovered panel inbound could not become a listener candidate
 * (lib/edges/inboundMapping.ts). `inactive` = the node does not serve it;
 * `tag` = the tag cannot be bound; `protocol` / `transport` / `security` =
 * outside the listener catalogue; `invalid` = a valid-looking combination the
 * registration validator still refused (detail carries the code).
 */
export const INBOUND_UNSUPPORTED_CODES = [
  'inactive',
  'loopback',
  'tag',
  'protocol',
  'transport',
  'security',
  'invalid',
] as const;
export type InboundUnsupportedCode = (typeof INBOUND_UNSUPPORTED_CODES)[number];

/**
 * Why an L4 endpoint's tick no longer counts (lib/edges/verification.ts
 * `verificationStaleReason`): the address, the listener or its configuration
 * moved, or (an enrolled node) only its REALITY key, short ids or clock bounds
 * did, so no client has proven the new key through that address.
 */
export const VERIFICATION_STALE_REASONS = ['verification_stale', 'reality_key_changed'] as const;
export type VerificationStaleReason = (typeof VERIFICATION_STALE_REASONS)[number];

/**
 * Notices a settings save answers with (`edge.<code>` in `warnings`), never
 * refusals: a drain that members' apps cannot outlive at the refresh hint
 * (`edge.updateIntervalHours`). `drain_below_refresh` = a replaced edge's drain
 * is under two refresh intervals; `burned_drain_below_refresh` = a burned
 * edge's drain is under one interval plus half an hour.
 */
export const SETTINGS_WARNING_CODES = [
  'drain_below_refresh',
  'burned_drain_below_refresh',
] as const;
export type SettingsWarningCode = (typeof SETTINGS_WARNING_CODES)[number];

/**
 * The one drain rule (the server answers with it as `warnings`, the settings
 * page and the origin dialog show it while typing): a replaced edge should
 * outlive two refresh intervals and a burned one an interval plus 30 minutes,
 * so members whose apps honour the hint move before the old address goes.
 * `originDrainMinutes` = an origin's own drain (then only that one is judged).
 */
export function drainWarningCodes(
  cfg: { drainMinutes: number; burnedDrainMinutes: number; updateIntervalHours: number },
  originDrainMinutes?: number,
): SettingsWarningCode[] {
  const minutes = cfg.updateIntervalHours * 60;
  const out: SettingsWarningCode[] = [];
  if ((originDrainMinutes ?? cfg.drainMinutes) < 2 * minutes) out.push('drain_below_refresh');
  if (originDrainMinutes === undefined && cfg.burnedDrainMinutes < minutes + 30)
    out.push('burned_drain_below_refresh');
  return out;
}

// --- checks from each country (docs/edges.md "Checks from each country") ---------------------

/** What one round says about an edge from one country (lib/edges/country/verdict.ts). */
export const COUNTRY_ROUND_RESULTS = ['proven', 'blocked', 'down', 'unknown'] as const;
export type CountryRoundResult = (typeof COUNTRY_ROUND_RESULTS)[number];

/** An edge's standing state in one country (its tracks combined, or the effective state). */
export const COUNTRY_TRACK_STATES = ['proven', 'blocked', 'unknown'] as const;
export type CountryTrackState = (typeof COUNTRY_TRACK_STATES)[number];

/** A provider location's grade in one country (lib/edges/country/group.ts `gradeOf`). */
export const COUNTRY_GROUP_GRADES = ['proven', 'blocked', 'mixed', 'unknown'] as const;
export type CountryGroupGrade = (typeof COUNTRY_GROUP_GRADES)[number];

/**
 * A CDN front's block in one country, read against its base domain's own
 * check (docs/edges.md § "A front's base domain", convex/lib/edges/probes/baseDomain.ts):
 * only the name is blocked (its base domain gets through), or the whole domain is.
 */
export const NAME_BLOCKS = ['subdomain_blocked', 'domain_blocked'] as const;
export type NameBlockKind = (typeof NAME_BLOCKS)[number];

/** Where an edge's effective state in a country comes from. */
export const COUNTRY_STATE_FROM = ['edge', 'group', 'mark'] as const;
export type CountryStateFrom = (typeof COUNTRY_STATE_FROM)[number];

/**
 * The country view (docs/edges.md "The country view", convex/lib/edges/country/view.ts):
 * why an address counts as it does from one country. Every basis but `probes`
 * and `none` is what delivery acts on (`edges.countryState`).
 */
export const COUNTRY_VIEW_ADDRESS_BASES = [
  'mark',
  'location_mark',
  'checks',
  'handshake',
  'never_reached',
  'location',
  'probes',
  'none',
] as const;
export type CountryViewAddressBasis = (typeof COUNTRY_VIEW_ADDRESS_BASES)[number];

/**
 * What a watched allowlist says about an edge address (docs/edges.md "Edge
 * addresses against allowlists"): listed, gone from it after being listed,
 * never on it, or not checked against the version in use yet.
 */
export const COUNTRY_LIST_MARK_STATES = ['listed', 'not_listed', 'left', 'checking'] as const;
export type CountryListMarkState = (typeof COUNTRY_LIST_MARK_STATES)[number];

/** Why a server name counts as it does from one country (`checks` = suggested, not applied). */
export const COUNTRY_VIEW_NAME_BASES = ['mark', 'checks_mark', 'checks', 'none'] as const;
export type CountryViewNameBasis = (typeof COUNTRY_VIEW_NAME_BASES)[number];

/**
 * Real-host controls (docs/edges.md "Real-host controls", convex/lib/edges/sni/realHost.ts):
 * one vantage's check of FCP's address and of the name's real site, read together.
 */
export const REAL_HOST_PAIRS = [
  'works',
  'name_blocked',
  'address_blocked',
  'ip_name_match',
  'ours_only',
  'inconclusive',
] as const;
export type RealHostPair = (typeof REAL_HOST_PAIRS)[number];

/** What one batch's pairs say about a name in a country (`thin`: too few to say, `mixed`: no majority). */
export const REAL_HOST_READINGS = [
  'works',
  'name_blocked',
  'address_blocked',
  'ip_name_match',
  'ours_only',
  'mixed',
  'thin',
] as const;
export type RealHostReading = (typeof REAL_HOST_READINGS)[number];

/** Why a real-site check was not dialled (`sniVantageProbes.error` on a `real_host` row). */
export const REAL_HOST_SKIPS = [
  'real_resolve',
  'real_private',
  'real_is_ours',
  'real_not_serving',
] as const;
export type RealHostSkip = (typeof REAL_HOST_SKIPS)[number];

/** Why the view could not work out what a member there is handed on a transport. */
export const COUNTRY_VIEW_HANDED_REASONS = [
  'render_off',
  'origin_disabled',
  'no_published',
] as const;
export type CountryViewHandedReason = (typeof COUNTRY_VIEW_HANDED_REASONS)[number];

/**
 * Every reason the server records on a round or a track (verdict.ts). The
 * admin words them in one place (routes/admin/edges/lib/statusWords.ts, pinned
 * by a test that reads the server's rules for the literals it writes).
 */
export const COUNTRY_REASONS = [
  'too_few',
  'no_evidence',
  'mixed',
  'controls_failed',
  'tls_unchecked',
  'tls_failed',
  'needs_repeat',
  'group_blocked',
  'country_wide',
  'expired',
  'handshake',
  'no_tcp_pairing',
  'recovered',
  'blocked',
  'never_reached',
] as const;
export type CountryReason = (typeof COUNTRY_REASONS)[number];

/**
 * Why a probe run could not measure (`probeRuns.error`, lib/edges/country/sourceHealth.ts
 * `failureCode`), plus `no_results` (it finished with nothing) and the bare run
 * statuses a run without a class falls back to.
 */
export const PROBE_FAILURE_CLASSES = [
  'auth',
  'rate_limited',
  'globalping_limit',
  'no_key',
  'no_vantages',
  'timeout',
  'service_error',
  'request_refused',
  'network',
  // FCP's own host has no route for the address family (no IPv6 on the host).
  'no_route',
  'error',
  'no_results',
  'failed',
] as const;
export type ProbeFailureClass = (typeof PROBE_FAILURE_CLASSES)[number];

/**
 * FCP's own client check (docs/edges.md § "FCP's own client check"): a real
 * client engine connects through an address with FCP's check credential and
 * fetches an egress-IP page. The engines the service holds, in the order a
 * check runs them. A check of an address runs the first two
 * (`ADDRESS_CHECK_ENGINES`, convex/edgeClientCheck.ts); a test of a send's
 * names runs every one the service reports.
 */
export const CLIENT_CHECK_ENGINES = ['sing-box', 'xray', 'mihomo'] as const;
export type ClientCheckEngine = (typeof CLIENT_CHECK_ENGINES)[number];

/** What one engine's session through an address answered (`ok`, else why not). */
export const CLIENT_CHECK_SESSION_CODES = [
  'ok',
  // A REALITY server handed the client to its target: it refused this client.
  'reality_refused',
  'tls_failed',
  'timeout',
  'refused',
  'reset',
  'unreachable',
  // Connected, but the egress page answered something that is not an address.
  'egress_unreadable',
  // The engine would not start with the configuration (a field it does not know).
  'config_refused',
  'session_failed',
] as const;
export type ClientCheckSessionCode = (typeof CLIENT_CHECK_SESSION_CODES)[number];

/**
 * The verdict over every engine, judged against a control address when one was
 * checked too (lib/edges/clientCheck/verdict.ts). `passed_with_refusals`: an
 * engine was refused here AND through the control (or a refusal the REALITY
 * verdict already predicts), so the address is as good as what members have.
 */
export const CLIENT_CHECK_VERDICTS = [
  'passed',
  'passed_with_refusals',
  'address_failed',
  'egress_mismatch',
  'node_unreachable',
] as const;
export type ClientCheckVerdict = (typeof CLIENT_CHECK_VERDICTS)[number];

/** Why no verdict was reached: nothing about the address itself. */
export const CLIENT_CHECK_UNCHECKED_CODES = [
  'not_configured',
  'unavailable',
  'unauthorized',
  'busy',
  'link_unavailable',
  'no_engine',
  'not_l4',
  // The check's whole budget ran out before every session could run.
  'out_of_time',
] as const;
export type ClientCheckUncheckedCode = (typeof CLIENT_CHECK_UNCHECKED_CODES)[number];
