/**
 * Codes -> words for the Servers admin area. The server speaks the code
 * vocabularies in `src/shared/contracts/edgeCodes.ts`; the CMS never shows an
 * operator a bare identifier. Every word is the glossary's (docs/servers.md,
 * "Words": node, address, transport, in use / spare / retiring, replace, trusted,
 * paused for safety), on every screen: there is one set of words, not a plain
 * and a technical one. `edgeCodes.test.ts` pins that every tuple literal has an
 * entry; `adminCopy.test.ts` that no copy uses a word the glossary retires or
 * an em-dash.
 *
 * Exports:
 *   EDGE_CODE_COPY                  code -> { label, explain, fix? } (typed complete over
 *                                   every code tuple; extra server codes allowed)
 *   EDGE_REFUSAL_COPY               the refusal-code group of that table (mutation refusals,
 *                                   plus `throttled`), shown as explain + fix in error lines
 *   codeLabel / codeExplain / codeFix(code)   with a humanised fallback for unknown codes
 *   humanizeCode(code)              'l7_auto_select_blocked' -> 'L7 auto select blocked'
 *                                   (code words in the glossary's: 'edge_x' -> 'Address x')
 *   ROTATION_PHASE_LABELS, phaseLabel
 *   EDGE_STATUS_LABELS, edgeStatusLabel, edgeStatusTone
 *   EDGE_HEALTH_LABELS, healthTone  the PROVIDER's own check of the node behind an edge
 *   outsideReachOf, OUTSIDE_REACH_LABELS, outsideReachTone   reachability from outside (probes)
 *   PUBLICATION_LABELS, publicationTone
 *   failedRunLabel(facts), providerAnswerWords(facts)   a failed run by its kind, the provider's words
 *   HOST_STATE_LABELS, SETUP_STEP_TITLES, SETUP_STATUS_LABELS
 *   ATTENTION_ACTION_LABELS, severityTone
 *   auditActionLabel(action)        audit `action` -> short sentence (small map + fallback)
 *   RESTORE_PHASE_WORDS, restorePhaseWords, SKIP_DIRECT, skipDirectHeldWords
 *   Tone                            the badge tone union the components share
 */
import type {
  AttentionAction,
  AttentionKind,
  AttentionSeverity,
  DeliveryUnavailableCode,
  FreedomWithheldReason,
  InboundUnsupportedCode,
  L7CertificateCode,
  LayerExclusionCode,
  PreflightBlockerCode,
  PoolCode,
  PreflightWarningCode,
  SetupAccountReason,
  SetupBlockerCode,
  SetupRunNeed,
  SetupStepId,
  SetupStepStatus,
  SettingsWarningCode,
  ClientCheckEngine,
  ClientCheckSessionCode,
  ClientCheckUncheckedCode,
  ClientCheckVerdict,
} from '../../shared/contracts/edgeCodes';
import { SETUP_RUN_STAGE_STEP } from '../../shared/contracts/edgeCodes';

export type Tone = 'neutral' | 'muted' | 'info' | 'success' | 'warning' | 'danger';

export interface CodeCopy {
  /** Two to five words, sentence case. */
  label: string;
  /** One sentence: what the code means. */
  explain: string;
  /** One sentence: what the operator can do about it (absent when nothing). */
  fix?: string;
  /**
   * Refusals only: the server's message names the specific reason (which
   * state of a zone, which DNS account check), so an error line shows it in
   * place of `fix` (lib/edgeErrors.ts); `fix` stays the fallback.
   */
  reasonFromServer?: boolean;
}

type KnownCode =
  | SetupBlockerCode
  | PreflightBlockerCode
  | PreflightWarningCode
  | AttentionKind
  | LayerExclusionCode
  | DeliveryUnavailableCode
  | PoolCode
  | SettingsWarningCode
  | L7CertificateCode
  | FreedomWithheldReason;

const COPY = {
  // --- a setup run's own errors (convex/lib/edges/stepErrors.ts) ----------------------
  internal_error: {
    label: 'FCP error',
    explain:
      'An error inside FCP stopped this step, not the provider. FCP tried it several times. The addresses made so far are kept.',
    fix: 'Try again.',
  },
  write_conflict: {
    label: 'Busy database',
    explain: 'Another job kept changing the same records, so the step could not save.',
    fix: 'Try again.',
  },
  system_error: {
    label: 'Temporary error',
    explain: 'The database had a temporary problem while the step ran.',
    fix: 'Try again.',
  },
  // --- origin --------------------------------------------------------------------------
  no_origin: {
    label: 'No node chosen',
    explain: 'The node has no target, so FCP does not know what the addresses should dial.',
    fix: 'Pick a node from a backend, pick a backend, or type the address by hand.',
  },
  no_backend_server: {
    label: 'Backend missing',
    explain: 'The node points at a backend that is not registered any more.',
    fix: 'Add the backend again under Servers, or choose another node.',
  },
  backend_unreachable: {
    label: 'Backend unreachable',
    explain:
      "The last health check of the node's backend failed, so its nodes and Hosts cannot be read.",
    fix: 'Check the backend under Settings, Backends and its network path, then retry.',
  },
  backend_no_host_management: {
    label: 'Backend cannot manage Hosts',
    explain: 'This backend type has no Hosts for FCP to flip.',
    fix: 'Nothing to change. Members follow address replacements through their subscriptions.',
  },
  backend_no_node_inventory: {
    label: 'No node inventory',
    explain: 'The backend has not reported its node list yet, so a backend node cannot be picked.',
    fix: 'Refresh the node candidates or wait for the next health check.',
  },
  // --- account -------------------------------------------------------------------------
  no_provider_account: {
    label: 'No provider account',
    explain: 'No cloud or CDN account is registered, so nothing can create an address.',
    fix: 'Add a provider account under Providers.',
  },
  no_compatible_account: {
    label: 'No compatible account',
    explain: 'No enabled account can carry this transport with any kind of address it allows.',
    fix: 'Add an account of a matching provider, or change what the transport speaks.',
  },
  credentials_untested: {
    label: 'Credentials untested',
    explain: 'The account credentials have never passed a test call against the provider.',
    fix: 'Run Test credentials on the account.',
  },
  credentials_failed: {
    label: 'Credentials failed',
    explain: 'The last credential test against the provider was refused.',
    fix: 'Replace the credentials on the account and test again.',
  },
  // credential test answers (an adapter's short codes)
  token_rejected: {
    label: 'Token rejected',
    explain:
      'The provider rejected this token. Cloudflare rejected it as both a user and an account API token. Gandi rejected it as a personal access token, or it lacks DNS permissions. Project Shield answers the same for a wrong key, a wrong site id, and a site with API usage switched off.',
    fix: 'Check that the token is active, not expired, and has the permissions the account form lists. Cloudflare takes user and account API tokens. Gandi takes personal access tokens only. For Project Shield, check the site id and that API usage is on for the site.',
  },
  token_not_active: {
    label: 'Token not active',
    explain: 'The provider knows this token, but it is disabled or expired.',
    fix: 'Enable the token or roll a new one in the provider dashboard, then test again.',
  },
  name_zone_unreachable: {
    label: 'Zone not reachable',
    explain: "The DNS account that holds this hostname's zone is gone or has no token.",
    fix: 'Restore the DNS account, or remove the records by hand and press Dismiss.',
  },
  name_taken: {
    label: 'Hostname already taken',
    explain: 'A record FCP did not write sits at this hostname, so FCP leaves it alone.',
    fix: 'Remove that record if it is stray, or give the address a new hostname.',
  },
  name_dns_refused: {
    label: 'DNS provider refused',
    explain:
      'The DNS provider refused to change the records, usually because the token cannot edit the zone.',
    fix: 'Give the DNS account a token that can edit this zone. FCP retries by itself.',
  },
  name_dns_rate_limited: {
    label: 'DNS provider busy',
    explain: 'The DNS provider asked FCP to slow down.',
    fix: 'Nothing to do. FCP retries on its next pass.',
  },
  name_dns_unreachable: {
    label: 'DNS provider did not answer',
    explain: 'The call to the DNS provider timed out or failed.',
    fix: 'FCP retries on its next pass. Look into it only if it lasts.',
  },
  dns_account_missing: {
    label: 'DNS account missing',
    explain:
      'This CDN front needs a DNS account for its records, and its location names none that still exists.',
    fix: 'On the provider page, add a location that names a DNS account.',
  },
  no_zones: {
    label: 'No DNS zone reached',
    explain: 'The token reaches no DNS zone.',
    fix: 'Give the token access to at least one zone, then test again.',
  },
  zone_mode_unknown: {
    label: 'Zone mode unknown',
    explain: "FCP has not read the zone's TLS mode and WebSocket setting yet.",
    fix: 'Check the location again on the provider page.',
  },
  zone_websockets_off: {
    label: 'Zone has WebSockets off',
    explain: 'The CDN zone refuses WebSocket upgrades, so it cannot front a WebSocket transport.',
    fix: 'Turn WebSockets on for the zone at the provider, then test the account again.',
  },
  // a CDN location's zone check (what the provider said about the zone)
  zone_unreadable: {
    label: 'Zone unreadable',
    explain: 'The key cannot read that zone.',
    fix: 'Give the key read access to the zone, then check the location again.',
  },
  zone_name_mismatch: {
    label: 'Zone name changed',
    explain: "The zone's name changed at the provider.",
    fix: 'Refresh the list of zones and pick it again.',
  },
  zone_ssl_off: {
    label: 'Zone encryption off',
    explain: "The zone's encryption mode is off, so a front there cannot serve HTTPS.",
    fix: 'Set Flexible, Full or Full (strict) on the zone at the provider, then check the location again.',
  },
  header_rule_forbidden: {
    label: 'Header rule refused',
    explain:
      "Cloudflare refused the Transform Rule that strips the member's address. Either the token cannot edit Transform Rules or the zone has no rules left.",
    fix: 'Grant the token "Transform Rules: Edit" on the zone or free a rule, then delete this front and build it again.',
  },
  zone_paused: {
    label: 'Zone paused',
    explain: 'The zone is paused at the provider.',
    fix: 'Resume the zone at the provider, then check the location again.',
  },
  zone_not_active: {
    label: 'Zone not active yet',
    explain:
      "The zone is not active at the provider yet, so records written there are never served. For Gandi, the domain's name servers must be Gandi LiveDNS.",
    fix: "Finish setting up the zone at the provider, then check the location again. For Gandi, point the domain's name servers at LiveDNS.",
  },
  zone_flattens_cnames: {
    label: 'Zone flattens every CNAME',
    explain:
      "The zone flattens every CNAME, so the certificate authority never sees the validation record the front's certificate needs.",
    fix: 'At the DNS provider, set CNAME flattening to the zone apex only, then check the location again.',
  },
  tls_configuration_missing: {
    label: 'TLS configuration not found',
    explain: 'The Fastly key does not see that TLS configuration.',
    fix: 'Pick one the key can see, or leave it empty for the default.',
  },
  location_check_failed: {
    label: 'Location check refused',
    explain: "This location's last check refused it, so no new address is planned there.",
    fix: 'Check it again from the provider page.',
  },
  // --- template ------------------------------------------------------------------------
  no_default_template: {
    label: 'No default template',
    explain:
      'The account has no default address template, so creating an address has no parameters.',
    fix: 'Create a template for the provider, or seed the compiled defaults under Templates.',
  },
  template_invalid: {
    label: 'Template invalid',
    explain: 'The template parameters do not pass the provider schema.',
    fix: 'Open the template under Templates and fix the flagged fields.',
  },
  // --- origin and listener --------------------------------------------------------------
  no_relay: {
    label: 'No node yet',
    explain: 'The node has not been registered yet.',
    fix: 'Finish the node step, or front the node from its page.',
  },
  relay_deleting: {
    label: 'Node is deleting',
    explain: 'The node is being deleted, so new work on it is refused.',
  },
  relay_without_listener: {
    label: 'No transport',
    explain: 'The node has no transport, so addresses have no port or protocol to carry.',
    fix: 'Add a transport, or front the node from its page.',
  },
  listener_not_deployed: {
    label: 'Transport not deployed',
    explain: 'This transport is not marked as live on the node yet.',
    fix: 'Mark the transport deployed once it is up.',
  },
  listener_disabled: {
    label: 'Transport disabled',
    explain: 'The transport is switched off, so no address can be in use for it.',
    fix: 'Enable the transport.',
  },
  needs_target: {
    label: 'REALITY target missing',
    explain: 'A REALITY transport needs the address and port it impersonates.',
    fix: 'Set the REALITY target on the transport.',
  },
  needs_names: {
    label: 'SNIs missing',
    explain: 'A transport that presents an SNI needs at least one active SNI.',
    fix: 'Add SNIs to the transport.',
  },
  no_udp_provider: {
    label: 'No UDP-capable provider',
    explain: 'No provider adapter forwards UDP, so this transport cannot be fronted today.',
    fix: 'Use a TCP transport, or wait for a UDP-capable provider.',
  },
  invalid_combination: {
    label: 'Invalid combination',
    explain: 'The protocol, stream type and security fields do not form a supported transport.',
    fix: 'Choose one of the catalogued combinations.',
  },
  reality_refuses_clients: {
    label: 'REALITY client compatibility',
    explain: 'Some apps may fail to connect even when an Xray client works.',
    fix: 'Check the node’s Xray version and the client version limits in realitySettings.',
  },
  client_refused: {
    label: 'A client cannot get through',
    explain:
      "FCP's check with real sing-box and Xray clients could not get one of them through an address in use.",
    fix: 'If the same client fails through every address, fix the transport, such as its REALITY minClientVer. Otherwise replace the address and check again.',
  },
  // The verdicts an attention row names as its reason (`client_refused`): the
  // same words as CLIENT_CHECK_COPY, which the check's own line and toast use.
  passed_with_refusals: {
    label: 'Works like the others',
    explain:
      'At least one client connected, and the ones that did not are refused through the other addresses too.',
  },
  address_failed: {
    label: 'Does not work',
    explain:
      "A client did not get through this address, though it gets through the transport's other addresses where there are any.",
  },
  egress_mismatch: {
    label: 'Reaches another node',
    explain:
      'A client connected, but its traffic left from another node, so the load balancer forwards somewhere else.',
  },
  node_unreachable: {
    label: 'Node not reached',
    explain: 'No client got through this address or through the other addresses of the transport.',
  },
  client_check_unavailable: {
    label: 'Check client not answering',
    explain:
      'The client-check service did not answer its last health check, so no address can be checked with a real client.',
    fix: "Make sure FCP's client check container is running with the same EDGE_CLIENT_CHECK_SECRET as the deployment.",
  },
  // Each reason (a setup-status warning's detail; the attention row words the verdict itself).
  reality_min_above: {
    label: 'Its minClientVer is too high',
    explain:
      "The transport's minClientVer is above what sing-box (1.8.1) or Mihomo (1.8.2) sends, so the server refuses them.",
    fix: 'Set "minClientVer" to "1.8.1" in the transport\'s realitySettings in the backend.',
  },
  reality_core_default: {
    label: 'No minClientVer set',
    explain:
      'With no minClientVer, Xray 26.7.11 to 26.7.28 let in only Xray clients from 26.3.27 on, so sing-box and Mihomo are refused.',
    fix: 'Add "minClientVer": "1.8.1" to the transport\'s realitySettings in the backend.',
  },
  reality_max_below: {
    label: 'Its maxClientVer is too low',
    explain:
      "The transport's maxClientVer is below what Mihomo (1.8.2) or sing-box (1.8.1) sends, so the server refuses them.",
    fix: 'Remove "maxClientVer" from the transport\'s realitySettings in the backend, or raise it to 1.8.2 or above.',
  },
  reality_core_key_share: {
    label: 'Old sing-box lacks a key share',
    explain:
      'From Xray 26.9.8 on, REALITY refuses a Client Hello without an X25519MLKEM768 key share, which sing-box sends only from 1.14.5 on.',
    fix: 'Members on an older sing-box app update it. Nothing to change on the transport.',
  },
  reality_core_unknown: {
    label: 'Node Xray version unknown',
    explain:
      "FCP could not read the node's Xray version, so it cannot tell whether sing-box and Mihomo get in.",
    fix: 'Check the node\'s Xray version in the backend, and set "minClientVer": "1.8.1" in the transport\'s realitySettings if it has none.',
  },
  members_dark: {
    label: 'Members get nothing',
    explain: 'Members of this node need an address, and none can be served yet.',
    fix: 'Put an address in use and turn rendering on.',
  },
  binding_deferred: {
    label: 'Go-live pending',
    explain: 'This node has not gone live, so members still get the direct address.',
    fix: 'Finish the guided setup to go live.',
  },
  // --- first edge ----------------------------------------------------------------------
  no_edge: {
    label: 'No address yet',
    explain: 'The node has no address, so nothing fronts it.',
    fix: 'Create or import an address.',
  },
  rotation_running: {
    label: 'Address replacement running',
    explain: 'An address replacement is running on this node. Wait for it to finish.',
  },
  account_budget_exhausted: {
    label: 'Daily budget spent',
    explain: 'The account has used its daily allocation budget.',
    fix: 'Raise the budget on the account or wait for the next UTC day.',
  },
  account_capacity_reached: {
    label: 'Account at capacity',
    explain: 'The account already runs its maximum number of live addresses.',
    fix: 'Raise the live-address cap on the account or destroy an address you no longer need.',
  },
  provision_failed: {
    label: 'Creating an address failed',
    explain: 'The last try to create an address for this node failed.',
    fix: 'Open the run to see the failing step, then retry.',
  },
  // --- qualification -------------------------------------------------------------------
  account_unqualified: {
    label: 'Account not trusted',
    explain: 'The account has not yet proven it can carry traffic end to end.',
    fix: 'Create a test address through the account, then mark it trusted.',
  },
  qualification_stale: {
    label: 'Trust stale',
    explain: 'The account was trusted with a template that has since changed.',
    fix: 'Trust the account again with the current template.',
  },
  qualification_credential_missing: {
    label: 'Test credential missing',
    explain: 'No test credential exists for this node, so a front cannot be proven.',
    fix: 'Make the test credential on the node page.',
  },
  credential_unsupported: {
    label: 'Credential unsupported',
    explain: "The node's backend cannot make a test credential of the kind the proof needs.",
  },
  front_unqualified: {
    label: 'Front not proven',
    explain: 'The CDN front has no current end-to-end proof, so it cannot be put in use.',
    fix: 'Check the address.',
  },
  front_failed: {
    label: 'Front proof failed',
    explain: 'The last end-to-end test through the CDN front failed.',
    fix: 'Check the transport and the zone settings, then check the address again.',
  },
  // --- publish -------------------------------------------------------------------------
  pool_empty: {
    label: 'Pool empty',
    explain: 'No address is in use for this node.',
    fix: 'Put an address in use.',
  },
  quarantined: {
    label: 'Paused for safety',
    explain:
      'An address replacement left the backend Hosts in an unknown state, so the node is frozen.',
    fix: 'Open the safety pause and keep either the previous or the current binding.',
  },
  hosts_operator_managed: {
    label: 'Hosts managed by hand',
    explain: 'FCP never writes the backend Hosts for this node, so it cannot flip them.',
    fix: 'Apply the plan by hand, or let FCP manage the Hosts.',
  },
  no_publishable_edge: {
    label: 'Nothing to put in use',
    explain: 'No spare address is ready to be put in use.',
    fix: 'Create a new address or fix the blocked one.',
  },
  // --- rendering -----------------------------------------------------------------------
  render_disabled: {
    label: 'Rendering off',
    explain:
      'FCP is not rewriting subscriptions, so members who must get fronted addresses get an unavailable response.',
    fix: 'Turn rendering on under Settings.',
  },
  relay_disabled: {
    label: 'Node disabled',
    explain: 'The node is switched off, so its members get an unavailable response.',
    fix: 'Enable the node.',
  },
  no_family_carries: {
    label: 'No app carries this node',
    explain:
      'No app FCP serves can carry a live transport of this node, so no sample subscription was checked.',
    fix: 'Check that the node has a deployed, enabled transport.',
  },
  preview_not_applied: {
    label: 'Preview did not apply',
    explain: 'A render preview produced no rewritten entry for at least one transport.',
    fix: 'Check the transport match rule against the backend body.',
  },
  entry_mismatch: {
    label: 'Entry mismatch',
    explain: 'The template entry found in the body disagrees with what the transport declares.',
    fix: 'Align the transport fields with the backend transport, or fix the match rule.',
  },
  mirrors_unvalidated: {
    label: 'Mirrors not validated',
    explain: 'A storage mirror still holds a body that predates the current pool.',
    fix: 'Wait for the mirror refresh, or trigger one.',
  },
  // --- automation ----------------------------------------------------------------------
  probes_disabled: {
    label: 'Reachability checks off',
    explain: 'Reachability checks are off, so the detector sees only reports and load.',
    fix: 'Turn reachability checks on under Settings.',
  },
  probe_sources_none: {
    label: 'No reachability sources',
    explain: 'Every reachability source is switched off.',
    fix: 'Turn on at least one reachability source under Settings.',
  },
  probe_countries_none: {
    label: 'No countries checked',
    explain: 'No country on the censored-country list has "Check addresses from here" on.',
    fix: 'Turn it on for a country under Servers, Countries: open the country, then Checks from here.',
  },
  edge_layer_disabled: {
    label: 'Block detector off',
    explain: 'The block detector is off, so the detector and the upkeep job do nothing.',
    fix: 'Turn on Automatically replace blocked addresses under Settings, Common.',
  },
  auto_rotate_off: {
    label: 'Automatic replacement off',
    explain: 'Automatic replacement is off globally or for this node.',
    fix: 'Turn on automatic replacement under Settings and on the node.',
  },
  l7_auto_select_blocked: {
    label: 'CDN auto-select off',
    explain:
      'Automatic selection of CDN front accounts is off, so replacements stay manual for them.',
    fix: 'Turn CDN auto-select on under Settings.',
  },
  // --- preflight: start guards ----------------------------------------------------------
  maintenance: {
    label: 'Maintenance freeze',
    explain:
      'The maintenance switch is on, so no new address job starts. Jobs already running finish.',
    fix: 'Resume new work under Settings when the maintenance is over.',
  },
  not_found: {
    label: 'Not found',
    explain: 'The node, address or replacement named by the request does not exist.',
  },
  deleting: {
    label: 'Deleting',
    explain: 'The node is being deleted, so no new operation is accepted.',
  },
  busy: {
    label: 'Node busy',
    explain: 'Another address replacement is already running on this node.',
  },
  auto_rotate_disabled: {
    label: 'Automatic replacement is off',
    explain: 'The detector asked for a replacement, but automatic replacement is off.',
    fix: 'Replace the address by hand, or turn on automatic replacement.',
  },
  concurrency: {
    label: 'Too many replacements',
    explain: 'The fleet-wide limit on replacements running at once is reached.',
    fix: 'Wait for a replacement to finish or raise the limit under Settings.',
  },
  target_not_published: {
    label: 'Target not in use',
    explain: 'The address to replace is not in use.',
  },
  cooldown: {
    label: 'In cooldown',
    explain: 'An address of this node was replaced recently, so it is inside its cooldown window.',
    fix: 'Wait for the cooldown, or force the replacement.',
  },
  daily_cap: {
    label: 'Daily cap reached',
    explain: 'This node has had as many replacements today as allowed.',
    fix: 'Wait for the next UTC day, or raise the cap.',
  },
  listener_not_found: {
    label: 'Transport not found',
    explain: 'The transport key does not exist on this node.',
  },
  panel_op_running: {
    label: 'A server change is running',
    explain: 'Servers is updating this node and holds its transports until it finishes.',
    fix: 'Wait for the change under Servers to finish, then try again.',
  },
  listener_unusable: {
    label: 'Transport unusable',
    explain: 'The transport is retired, disabled or not deployed.',
  },
  l7_auto_select_disabled: {
    label: 'CDN auto-select disabled',
    explain: 'Automatic selection would pick a CDN front but that is switched off.',
    fix: 'Choose the account by hand, or turn CDN auto-select on.',
  },
  l7_replacement_cap: {
    label: 'CDN replacement cap',
    explain:
      'This node already replaced a CDN front with one at the same provider as often as allowed today.',
  },
  validation: {
    label: 'Invalid request',
    explain: 'The request body did not pass validation.',
  },
  // --- preflight: publishability --------------------------------------------------------
  edge_not_active: {
    label: 'Address not active',
    explain: 'Only an active address can be put in use.',
  },
  already_published: {
    label: 'Already in use',
    explain: 'The address is already in use.',
  },
  no_address: {
    label: 'No address',
    explain: 'The provider has not given this address its IP or hostname yet.',
  },
  listener_retired: {
    label: 'Transport retired',
    explain: 'The transport behind this address is retired.',
  },
  listener_no_active_name: {
    label: 'No active SNI',
    explain: 'Every SNI of this transport is retired.',
    fix: 'Reactivate or add an SNI.',
  },
  provider_mismatch: {
    label: 'Provider mismatch',
    explain: 'The transport is scoped to another provider than the address.',
  },
  transport_not_carried: {
    label: 'Transport not carried',
    explain: "This kind of address cannot carry the transport's stream type.",
  },
  protocol_not_carried: {
    label: 'Protocol not carried',
    explain: "This kind of address cannot carry the transport's protocol.",
  },
  layer_mismatch: {
    label: 'Wrong kind of address',
    explain: 'The transport does not allow this kind of address.',
  },
  origin_tls_mismatch: {
    label: 'Node TLS mismatch',
    explain: 'The CDN front would dial the node with a TLS mode the transport does not declare.',
  },
  front_stale: {
    label: 'Front proof stale',
    explain: 'The end-to-end proof of the CDN front has expired.',
    fix: 'Check the address again.',
  },
  account_mismatch: {
    label: 'Account mismatch',
    explain: 'The transport is scoped to another account than the address.',
  },
  edge_unhealthy: {
    label: 'Provider check failing',
    explain:
      "The provider's own check of the node behind this address is failing or partly failing.",
  },
  unverified_endpoint: {
    label: 'Address not yet tested',
    explain:
      'An address goes live only once you test its current configuration with a real session.',
    fix: 'Import the test link into a client, connect, then mark the address as working.',
  },
  no_verified_spare: {
    label: 'No tested spare',
    explain:
      "Replacing this address needs a spare you have tested, unless FCP's own client check is on and can make and check one.",
    fix: "Create and test a spare, or turn on FCP's client check in Settings, Automatic work.",
  },
  no_assigned_location: {
    label: 'No location for it',
    explain:
      "FCP makes and checks a replacement itself only in this node's locations, and none can take this one. Each is switched off, untrusted by hand, full or at its spending cap.",
    fix: 'Add a location to this node, or free one up, then replace.',
  },
  // The code an older build stored for the same refusal (`relays.suspicion.lastRotateError`
  // keeps it until another rotation overwrites it): the same words.
  no_ticked_location: {
    label: 'No location for it',
    explain:
      "FCP makes and checks a replacement itself only in this node's locations, and none can take this one. Each is switched off, untrusted by hand, full or at its spending cap.",
    fix: 'Add a location to this node, or free one up, then replace.',
  },
  replacement_reblocked: {
    label: 'Replacement blocked again',
    explain:
      'This replacement looked blocked again soon after going into use, so FCP stopped replacing it. A member may have leaked it, or the network now blocks this whole provider.',
    fix: 'Check whether other sites on this provider fail from that country too. If they do, a new address will not help; if not, check who receives this transport. Then resume automatic replacement on the node page.',
  },
  transport_blocked: {
    label: 'Connection type looks blocked',
    explain:
      'Every address in use is blocked in a country, and a new one was blocked there too, so the connection type itself looks blocked there. FCP keeps the addresses in use and tries one new address again a day later.',
    fix: 'Nothing to replace. Members in that country need another connection mode meanwhile.',
  },
  fresh_name_blocked: {
    label: 'New hostname blocked before use',
    explain:
      'A new hostname on this CDN was blocked in a country before anyone got it, so the network there blocks the whole CDN. FCP pauses automatic replacement for that country, keeps the address in use, and tries one new hostname when the pause ends.',
    fix: 'Nothing to replace. Members in that country need another way in, such as a load balancer address or another mode.',
  },
  cdn_refused: {
    label: 'CDN refused in a country',
    explain:
      "This CDN's reference site fails from that country but works elsewhere, so the network there blocks the whole CDN. FCP keeps the address in use until the reference site gets through.",
    fix: 'Nothing to replace. Members in that country need another way in, such as a load balancer address or another mode.',
  },
  domain_blocked: {
    label: 'Whole domain blocked',
    explain:
      "This front's base domain fails from that country too, while it works elsewhere, so the network there blocks every name under the domain. A new name under it would fail the same way, so FCP keeps the address in use.",
    fix: 'Add a zone under another domain to the CDN account, so a replacement can get a name there.',
  },
  subdomain_blocked: {
    label: 'Name blocked',
    explain:
      "This front's name fails from that country while its base domain gets through, so only this name is blocked. A new name under the same domain can work.",
  },
  // --- FCP's own client check in a replacement (rotation events and outcomes) ---------------
  client_check: {
    label: "FCP's client check",
    explain: 'FCP checked the new address with its own sing-box and Xray clients.',
  },
  client_check_failed: {
    label: "Failed FCP's client check",
    explain:
      "FCP's clients did not get through the new address as they do through the one in use, so it was removed unused. The next automatic try waits an hour.",
    fix: 'Check the node and the provider location, or replace by hand.',
  },
  client_check_unconfirmed: {
    label: 'Checked but not confirmed',
    explain:
      "FCP's clients got through, but the check cannot replace your test. The location is no longer one of this node's locations or you untrusted it, or the client check is off.",
    fix: 'Test the address yourself, then put it in use.',
  },
  // --- preflight: selection -------------------------------------------------------------
  no_compatible_listener: {
    label: 'No compatible transport',
    explain: 'No transport on the node can be fronted by any kind of address.',
  },
  no_compatible_layer: {
    label: 'No kind of address fits',
    explain: 'The transport allows no kind of address.',
  },
  no_account_for_layer: {
    label: 'No account for this kind',
    explain: 'No enabled account provides the kind of address the transport needs.',
    fix: 'Add an account of a matching provider.',
  },
  no_account_for_provider: {
    label: 'No account for provider',
    explain: 'The transport is scoped to a provider that has no enabled account.',
  },
  no_qualified_account: {
    label: 'No trusted account',
    explain: 'No enabled account is trusted for this kind of address.',
    fix: 'Trust an account by creating a test address through it.',
  },
  accounts_exhausted: {
    label: 'Accounts exhausted',
    explain: 'Every candidate account is out of budget or capacity.',
  },
  locations_refused: {
    label: 'Locations refused recently',
    explain:
      'Every location that could take this refused to create an address for this node in the last few hours, so automatic work waits.',
    fix: 'Fix the quota or setting the provider named and add an address there by hand, or add another location.',
  },
  // A rotation event: the run's create was refused for good, so the node's automatic work keeps out of the location.
  location_held: {
    label: 'Location held',
    explain:
      "The provider refused this create for good, so this node's automatic work skips the location for 6 hours.",
  },
  account_not_found: {
    label: 'Account not found',
    explain: 'The named account does not exist.',
  },
  location_not_found: {
    label: 'Location not found',
    explain: 'The named location does not exist on that account.',
  },
  location_disabled: {
    label: 'Location switched off',
    explain: 'The named location is switched off on its account.',
    fix: 'Switch it on from the provider page, or pick another location.',
  },
  location_capacity_reached: {
    label: 'Location full',
    explain: 'The location already runs as many addresses as its limit allows.',
    fix: 'Raise the limit on the location or pick another one.',
  },
  borrower_refused: {
    label: 'Shared token refused',
    explain:
      "Another provider account uses this account's token, and the new token failed that account's own test.",
    fix: 'Give the new token the permissions that account needs too, then replace the credentials again.',
  },
  location_unreachable: {
    label: 'A location is not reachable',
    explain: 'The new credentials could not read one of the account locations in use.',
    fix: 'Use credentials that reach every location, or switch that location off first.',
  },
  placement_missing: {
    label: 'Address has no location',
    explain: 'FCP does not know which region this address was made in, so it will not act on it.',
    fix: 'Find it in the provider console and remove it there if it is unused.',
  },
  account_disabled: {
    label: 'Account disabled',
    explain: 'The named account is switched off.',
  },
  account_untested: {
    label: 'Account untested',
    explain: 'The named account has not passed a credential test.',
    fix: 'Run Test credentials on the account.',
  },
  account_incompatible: {
    label: 'Account incompatible',
    explain: 'The named account cannot carry this transport.',
  },
  dns_account_not_fronting: {
    label: 'DNS account, not a front',
    explain:
      'This is a DNS-only account. It holds the records for L7 fronts and carries no member traffic.',
    fix: 'Pick an address provider account, or set this account to DNS and fronting on its page.',
  },
  template_not_found: {
    label: 'Template not found',
    explain: 'The named template does not exist.',
  },
  // --- preflight: plan phase ------------------------------------------------------------
  dns_account_disabled: {
    label: 'DNS account disabled',
    explain: 'The DNS account this front writes its records through is switched off.',
    fix: 'Switch the DNS account on from its provider page.',
  },
  hostname_pool_empty: {
    label: 'No hostname left',
    explain:
      'Every hostname listed on this account was taken by a front before, or none sits one label under this zone. The provider has no way for FCP to add one.',
    fix: "Add a hostname to the site at the provider, then add it to the account's hostname list.",
  },
  dns_zone_missing: {
    label: 'DNS zone missing',
    explain: 'This location names no DNS zone.',
    fix: 'Add a location in one of the zones the account reaches.',
  },
  origin_transport_missing: {
    label: 'No way to reach the node',
    explain: 'The transport does not declare how a CDN front should dial the node.',
    fix: 'Edit the transport and turn on "A CDN front can reach this transport", or front the node from its page.',
  },
  origin_cert_not_public: {
    label: 'Node certificate not public',
    explain:
      'A front that dials the node over TLS needs a publicly trusted certificate on the node.',
    fix: 'Give the node a publicly trusted certificate, or let the front dial it over plain HTTP.',
  },
  origin_cert_name_uncovered: {
    label: 'Node hostname not on certificate',
    explain:
      'Over TLS the front dials the node by a hostname its certificate must cover, never by IP address.',
    fix: 'Address the node by a hostname on its certificate, or add the hostname to the certificate.',
  },
  origin_port_unsupported: {
    label: 'Node port not supported',
    explain:
      'This front cannot dial the node on that port. Fastly dials only 443 over TLS or 80 over plain HTTP, CloudFront 80, 443 or 1024 and up, EdgeOne 1 to 65535.',
    fix: "Move the node's transport to a port this front dials.",
  },
  origin_not_a_name: {
    label: 'Node is an IP address',
    explain:
      'A CloudFront front dials its node by hostname, never by IP address. An EdgeOne front that sends the node address as Host needs a hostname too.',
    fix: 'Give the node a hostname, the one on its certificate for TLS, and register the node by it.',
  },
  retest_required: {
    label: 'Test again',
    explain: 'A certificate setting of this account changed since the last test.',
    fix: 'Test the account again.',
  },
  // --- an L7 front's certificate (L7_CERTIFICATE_CODES) ---------------------------------
  caa_forbids_ca: {
    label: 'CAA forbids the CA',
    explain: "The zone's CAA records do not allow the account's certificate authority to issue.",
    fix: "Allow the authority under issue, or issuewild for the shared wildcard, then test again. Certainly is certainly.com, Let's Encrypt letsencrypt.org, GlobalSign globalsign.com, and a Cloudflare zone uses letsencrypt.org, pki.goog or ssl.com.",
  },
  edge_certificate_missing: {
    label: 'No address certificate',
    explain:
      'The zone has no certificate for its first-level subdomains, so a front there cannot serve HTTPS.',
    fix: 'Turn on Universal SSL for the zone at the provider, or order a wildcard certificate, then check the location again.',
  },
  edge_certificate_pending: {
    label: 'Address certificate on its way',
    explain: "The zone's certificate for its first-level subdomains is still being issued.",
    fix: 'Nothing to do. The front carries on once it is issued.',
  },
  hostname_not_served: {
    label: 'Site not serving this name',
    explain:
      'Project Shield does not answer for this hostname with a valid certificate. The name is not on the site, its ownership record is missing, or the certificate is still being issued (about 15 minutes after the record verifies).',
    fix: 'In the Project Shield dashboard, add the hostname to the site and create the ownership record it shows. The front carries on by itself once Shield serves the name.',
  },
  domain_not_activated: {
    label: 'Hostname not activated yet',
    explain:
      'The certificate is issued, but the provider has not activated it for the front\'s hostname, so it answers "unknown domain".',
    fix: 'Usually nothing, as the front carries on once it is activated. If it times out, replace the front.',
  },
  tls_caa_conflict: {
    label: 'Certificate blocked by CAA',
    explain: "The zone's CAA records stop the provider's certificate authority from issuing.",
    fix: "Allow the account's authority (certainly.com, letsencrypt.org or globalsign.com) in the zone's CAA records. Issuance resumes by itself.",
  },
  tls_challenge_conflict: {
    label: 'Validation record conflict',
    explain:
      'Other records sit at the validation hostname, so the provider cannot validate the certificate.',
    fix: 'Remove the other records at that hostname. Issuance resumes by itself.',
  },
  tls_challenge_missing: {
    label: 'Validation record missing',
    explain: "The certificate's DNS validation record is missing or wrong.",
    fix: 'Check the validation record in the DNS zone, or replace the front so FCP writes it again.',
  },
  tls_authorization_failed: {
    label: 'Hostname validation failed',
    explain: "The provider could not validate the certificate's hostname.",
    fix: 'Check the zone’s CAA records and the validation record, then replace the front.',
  },
  tls_authorization_warning: {
    label: 'Certificate warning',
    explain: 'The provider reports a certificate validation problem FCP does not recognise.',
    fix: 'Open the certificate at the provider to read the warning.',
  },
  tls_failed: {
    label: 'Certificate failed',
    explain: 'The provider gave up issuing the certificate.',
    fix: 'Fix what it waited on, then retry the certificate at the provider or replace the front.',
  },
  certificate_expiring: {
    label: 'Certificate renewal late',
    explain:
      "The account's shared wildcard certificate expires within a week, or already has, and was not renewed.",
    fix: 'Fix what the account page says it waits on, such as a CAA or validation record. The provider then renews it.',
  },
  shared_certificate_ambiguous: {
    label: 'Wildcard not reusable',
    explain:
      "Another certificate this account would not order already covers the zone's wildcard, so a new front cannot share it.",
    fix: "Remove that certificate at the provider, match the account's settings to it, or switch to one certificate per front.",
  },
  shared_certificate_failed: {
    label: 'Shared certificate failed',
    explain:
      "The account's shared wildcard certificate failed to issue, so a new front cannot get one.",
    fix: 'Fix what the account page says it waited on and retry at the provider, or switch to one certificate per front.',
  },
  // --- preflight warnings ---------------------------------------------------------------
  edge_disabled: {
    label: 'Block detector off',
    explain: 'The block detector is off, so this runs but nothing automatic follows.',
  },
  probe_disabled: {
    label: 'Reachability checks off',
    explain: 'The new address is not checked from outside until reachability checks are on.',
  },
  mark_pepper_missing: {
    label: 'Report pepper missing',
    explain:
      'The report-dedupe pepper is not set, so member reports carry no weight in the detector.',
    fix: 'Set the mark pepper environment variable on the backend.',
  },
  unpublished_result: {
    label: 'Result stays a spare',
    explain: 'The address is created as a spare and not put in use.',
  },
  l7_manual_only: {
    label: 'CDN fronts are manual',
    explain: 'CDN auto-select is off, so this front is never picked automatically.',
  },
  // --- attention kinds ------------------------------------------------------------------
  quarantine: {
    label: 'Paused for safety',
    explain:
      'An address replacement left the backend Hosts in an unknown state, so the node is frozen until you resolve it.',
    fix: 'Inspect the live Hosts and keep the previous or the current binding.',
  },
  needs_operator: {
    label: 'Address stuck',
    explain: 'An address ended in a state FCP cannot resolve on its own.',
    fix: 'Destroy, forget or reactivate the address.',
  },
  host_unresolved: {
    label: 'Host unresolved',
    explain: 'A backend Host operation had an uncertain outcome and blocks further Host writes.',
    fix: "Look at the transport's Host and adopt or release it in the backend.",
  },
  rotation_failed: {
    label: 'Address replacement failed',
    explain: 'The last address replacement on this node ended in failure.',
    fix: 'Open the replacement to see the failing step.',
  },
  qualification_lapsed: {
    label: 'Front proof lapsed',
    explain: 'A CDN front in use has lost its end-to-end proof.',
    fix: 'Check the address again.',
  },
  block_suspected: {
    label: 'Block suspected',
    explain: 'The detector suspects a censor is blocking an address in use.',
    fix: 'Replace the address, or wait for corroboration.',
  },
  block_simulated: {
    label: 'Test block running',
    explain:
      'A test block is running, and the detector may really replace the address it treats as blocked.',
    fix: 'End the test on the node page when you are done.',
  },
  edge_unreachable: {
    label: 'Address unreachable',
    explain: 'Reachability checks cannot reach an address in use from at least one country.',
    fix: 'Check it again, or replace the address if it stays unreachable.',
  },
  probe_source_failing: {
    label: 'A reachability source is failing',
    explain:
      'A reachability source has returned nothing for hours, so countries only it covers read as not known.',
    fix: 'Check its credential and budget in Settings, Probes.',
  },
  country_wide_failure: {
    label: 'Failing from a whole country',
    explain:
      'Most addresses checked from this country failed at once, which points at an outage or a problem with the checks, so FCP reads them as not known.',
    fix: 'Look at the reachability sources on the Probes page, then check again later.',
  },
  new_edge_blocked_in: {
    label: 'Spare blocked in a country',
    explain:
      'A spare that was never in use is blocked from a censored country but works from elsewhere.',
    fix: 'Replace the spare, or mark the country if you know better.',
  },
  certificate_waiting: {
    label: 'Certificate waiting',
    explain:
      "A front's certificate waits on a change outside FCP, such as a CAA or validation record in the DNS zone.",
    fix: 'Open it to see what the certificate waits on.',
  },
  agent_waiting: {
    label: 'Waiting for the node',
    explain:
      'A new tunnel is made, but the agent on its node is not running yet, so nothing reaches the node through it.',
    fix: 'Open the address and run the command it shows on the node.',
  },
  provisioned: {
    label: 'Address made',
    explain: 'The provider made the new address. FCP checks it next.',
  },
  setup_run_failed: {
    label: 'Setup stopped',
    explain: 'The guided setup for this node stopped before it finished. Its run says why.',
    fix: 'Open the run and try again, or remove fronting to start over.',
  },
  pool_below_desired: {
    label: 'Fewer addresses in use than wanted',
    explain: 'Fewer addresses are in use than the node wants.',
    fix: 'Create an address or put one in use.',
  },
  go_live_pending: {
    label: 'Go-live pending',
    explain:
      'An address is in use but this node has not gone live, so members keep the direct address.',
    fix: 'Finish the guided setup to go live.',
  },
  pool_rebalance: {
    label: 'Make room in the pool',
    explain:
      'A transport or provider of this node has no address in use, and the pool is full at its cap.',
    fix: 'Make room: send one extra address back to spare, then put the missing one in use.',
  },
  pick_cooling: {
    label: 'A location is cooling',
    explain:
      'An address in this location was just blocked here, so automatic work leaves the location alone for a while.',
  },
  reduced_resilience: {
    label: 'No backup elsewhere',
    explain:
      'Members on these transports have no backup at another provider, because every location carrying them is at one provider.',
    fix: 'Add a location of another provider to this node.',
  },
  needs_test: {
    label: 'Blocked, spare untested',
    explain:
      "This node's address looks blocked. Automatic replacement has no tested spare, and FCP's client check cannot make one because it is off or not answering, or no location of this node can take one.",
    fix: "Turn on FCP's client check and add a location to this node, or test the spare with a real session, then replace.",
  },
  auto_replace_held: {
    label: 'Automatic replacement held',
    explain:
      'A replacement was blocked again soon after going into use, so FCP stopped replacing this transport. A member may have leaked it, or the network now blocks this whole provider.',
    fix: 'Check whether other sites on this provider fail from that country too. If they do, leave it held, since a new address will not help. If not, check who receives this transport, then resume automatic replacement on the node page.',
  },
  meant_for_blocked: {
    label: 'Location blocked for its country',
    explain:
      'This location is set for a country, but its checks show it blocked there, so members there get other addresses until it works again.',
    fix: 'Pick another location for that country on the account page, or mark this one if the checks are wrong.',
  },
  audience_only_left: {
    label: 'Only contained addresses left',
    explain:
      'Every address this transport has in use is limited to some countries, so members elsewhere or with no country get none.',
    fix: 'Put an address for everyone in use on this transport, in a location not limited to some countries.',
  },
  audience_idle: {
    label: 'Contained addresses unused',
    explain:
      'This node has country-only addresses in use, but ordering by country is off, so nobody gets them.',
    fix: 'Turn ordering by country back on under Settings, or switch those locations back to everyone.',
  },
  audience_pool_down: {
    label: 'Country on shared addresses',
    explain:
      "This country's own addresses for this transport on this node are all blocked there or cannot be handed out. Its members get shared addresses until one of theirs works, and their reports still never replace a shared address.",
    fix: "Replace the country's own address now or wait for tomorrow's budget, or stop the country's own addresses on this node.",
  },
  country_defaults_waiting: {
    label: 'Country defaults waiting',
    explain:
      "A country's default picks are not on this node yet. It first needs the rendezvous walk, ordering by country, room in its pool, or room for more locations (six at most). Members there keep the shared addresses meanwhile.",
    fix: 'Switch the node to the rendezvous walk on its page (members move once), turn on ordering by country, or opt the node out of that country.',
  },
  audience_stale_keys: {
    label: 'Keys not moved to own addresses',
    explain:
      "Some keys of this country on this node have not refreshed since it moved to its own addresses. They keep the shared addresses, which this country's reports no longer replace.",
    fix: 'Most move at their next refresh. Members who never refresh need to update their subscription in the app.',
  },
  location_short: {
    label: 'Location short of addresses',
    explain:
      'This location holds fewer addresses of a transport than it is set to. Upkeep puts a spare there in use first, then buys one, unless something below holds it back.',
    fix: 'Clear what holds it back, add a spare address there, or lower the count on the node page.',
  },
  location_refused: {
    label: 'A location refused an address',
    explain:
      "The provider refused to create an address here (a quota, a setting, or its sign-in), so this node's automatic work uses another location for a while.",
    fix: "Read the provider's reason on the failed run and fix what it names. An address you add there by hand lifts the hold.",
  },
  open_lane_empty: {
    label: 'No open address',
    explain:
      "This node's open addresses, the ones new and suspected accounts get, are all gone, so those members get nothing until one is replaced.",
    fix: 'Wait for the next open address, add one, or raise the open addresses wanted on the node.',
  },
  audience_budget: {
    label: 'Country budget used',
    explain:
      "This country's own addresses on this node were replaced as often as today's budget allows. They never use the replacements kept for everyone's addresses.",
    fix: 'They are replaced again tomorrow (UTC). Replace one by hand, or raise the budget under Settings or on the node.',
  },
  open_lane_budget: {
    label: 'Open address budget used',
    explain:
      "Open addresses were replaced as often as today's budget allows. They never use the replacements kept for trusted addresses.",
    fix: 'They are replaced again tomorrow (UTC). Raise the budget under Settings if needed.',
  },
  lanes_need_spread: {
    label: 'Spread members first',
    explain:
      "Trusted addresses stay out of reach only if members of a blocked address scatter, so spread members over this node's addresses first.",
  },
  single_address: {
    label: 'Only one address in use',
    explain:
      'Only one address is in use where more are wanted, so a block leaves members with nothing for the 10 to 15 minutes a replacement takes.',
    fix: 'Put a second address in use. If one is enough, set Addresses wanted in use to 1.',
  },
  spare_untested: {
    label: 'Spare address untested',
    explain: 'A spare address exists but has not been tried with a real session yet.',
    fix: 'Test it once, and automatic replacement can then use it.',
  },
  retest_needed: {
    label: 'Retest needed',
    explain:
      'The transport or the address changed since you tested it, so the test no longer counts.',
    fix: 'Test the address again against its current configuration.',
  },
  address_name_stuck: {
    label: 'Address hostname stuck',
    explain:
      "FCP failed several times to create, move or remove a load balancer address's hostname, and one it was removing may still point at a released address.",
    fix: 'Open the address and remove its records in the DNS zone by hand if they are still there, then press Dismiss, or press New hostname.',
  },
  test_key_cleanup: {
    label: 'Test key not removed',
    explain: 'A temporary test key could not be removed from the server after several tries.',
    fix: 'Check the server, remove the key by hand if it is still there, then retry the cleanup.',
  },
  direct_host_reappeared: {
    label: 'Direct address reappeared',
    explain:
      "A backend Host handing out a node's own address was re-enabled or added. Until it is hidden, members get no body or one without that entry.",
    fix: 'Hide it in the backend, or add it to the node so FCP hides it for you.',
  },
  front_host_unused: {
    label: 'Old front no longer used',
    explain:
      'A backend Host on a node dials a front FCP did not build, such as a hand-made load balancer. Members no longer get it, but apps not refreshed since go-live still use it.',
    fix: 'Once its traffic stops, delete the front at its provider and its Host in the backend. Members whose app stops connecting should update their subscription.',
  },
  restore_in_progress: {
    label: 'Restoring the direct address',
    explain: 'FCP is putting the direct addresses back on this node, one checked step at a time.',
    fix: 'Nothing yet. Open the node to watch it. Other changes to it wait until it finishes.',
  },
  maintenance_frozen: {
    label: 'Maintenance freeze on',
    explain:
      'No new address job starts while the maintenance switch is on. Jobs already running finish.',
    fix: 'Resume new work when the maintenance is over.',
  },
  // --- layer exclusions -----------------------------------------------------------------
  protocol_not_http_transport: {
    label: 'Not an HTTP transport',
    explain: 'A CDN front carries only WebSocket, HTTP Upgrade or gRPC streams.',
  },
  l7_proof_unsupported: {
    label: 'No CDN proof',
    explain: 'Only a VLESS transport over HTTP and TLS has an authenticated end-to-end proof.',
  },
  host_header_rejected: {
    label: 'Host header rejected',
    explain:
      'The node accepts only its own hostnames in the Host header, so the CDN hostname is refused.',
    fix: 'Let the transport accept any Host header, or add the address hostnames to the certificate.',
  },
  origin_plaintext: {
    label: 'Node is plaintext',
    explain:
      'The node speaks plaintext HTTP behind the CDN, so it cannot be reached directly on L4.',
  },
  no_server_names: {
    label: 'No SNIs',
    explain: 'The transport has no SNI, so a CDN front cannot dial it over TLS.',
  },
  cert_not_public: {
    label: 'Certificate not public',
    explain: 'The node certificate is not publicly trusted, so a CDN front cannot verify it.',
    fix: 'Use a publicly trusted certificate on the node.',
  },
  cert_name_uncovered: {
    label: 'SNI not on certificate',
    explain: 'An active SNI is not covered by the node certificate.',
    fix: 'Add the SNI to the certificate or retire it on the transport.',
  },
  project_unresolved: {
    label: 'No project to create in',
    explain:
      "This Scaleway location has no Project id, and the API key's default project could not be read.",
    fix: 'Set the Project id on the location, or let the key read its own details in IAM and test the account again.',
  },
  size_not_multicloud: {
    label: 'Size takes Scaleway servers only',
    explain: 'This size only accepts servers hosted at Scaleway.',
    fix: "Set the location's size, or the node's own size option, to a multi-cloud one such as LB-GP-L or LB-GP-XL.",
  },
  origin_not_public: {
    label: 'Address is not public',
    explain:
      "The node's address is private, loopback or reserved, so a provider's load balancer cannot reach it.",
    fix: "Give the node's public IP address.",
  },
  origin_not_ip: {
    label: 'Address is a hostname',
    explain: 'A load balancer forwards to an IP address, never to a hostname.',
    fix: "Give the node's public IP address.",
  },
  l4_not_for_websocket: {
    label: 'No load balancer for WebSocket',
    explain:
      "A load balancer cannot front a WebSocket node, because members would send the node's own hostname, which certificate logs expose.",
    fix: 'Use a CDN.',
  },
  // --- delivery unavailable -------------------------------------------------------------
  relay_missing: {
    label: 'Node missing',
    explain: 'A delivery binding still covers this node but the node row is gone.',
    fix: 'Release the binding under Settings, or register the node again.',
  },
  no_render_key: {
    label: 'No render key',
    explain: 'The subscription has no render key, so a stable assignment cannot be made.',
  },
  empty_pool: {
    label: 'Empty pool',
    explain: 'No address is in use, so nothing can be rendered for members.',
    fix: 'Put an address in use.',
  },
  unsupported_format: {
    label: 'Format unsupported',
    explain: 'The renderer has no codec for this client format and transport combination.',
  },
  no_entries: {
    label: 'App gets no connection',
    explain:
      "The backend served this app no connection because its format cannot carry the node's protocol, such as VLESS on an old Clash app or XHTTP on sing-box.",
    fix: 'Members need an app that supports the mode, such as a Mihomo (Clash Meta) app. Where FCP can tell, it sends the app a notice instead.',
  },
  // Counted beside the refusals: the app got the notice config in place of a connection.
  app_notice: {
    label: 'App too old: notice sent',
    explain:
      'The app cannot speak this mode, so FCP served a config whose entries tell the member to install a current app, and their account page says so for a week.',
  },
  // A preview's per-listener note: the family's format has no way to carry the listener.
  family_cannot_carry: {
    label: 'App cannot carry this transport',
    explain:
      'This app cannot speak what the transport speaks, such as XHTTP on sing-box, so the backend gives it no entry.',
    fix: 'Members on such an app need one that speaks it, such as a Mihomo (Clash Meta) app.',
  },
  no_match: {
    label: 'No template entry',
    explain: 'No entry in the backend body matched the transport match rule.',
    fix: 'Check the Host remark or the address match rule.',
  },
  ambiguous_match: {
    label: 'Ambiguous match',
    explain: 'More than one entry in the backend body matched the transport.',
    fix: 'Tighten the match rule or remove the duplicate Host.',
  },
  leak_detected: {
    label: 'Node address leaked',
    explain: "An outgoing entry still carried the node's own address, so the body was withheld.",
  },
  render_failed: {
    label: 'Could not rewrite',
    explain:
      'The body could not be rewritten in this format for another reason, so it was withheld.',
  },
  // --- extra server codes the components may meet (vetoes, host states) ------------------
  node_offline: {
    label: 'Node offline',
    explain: 'The node is offline, so the suspicion is an outage rather than a block.',
  },
  origin_unreachable: {
    label: 'Node unreachable through its front',
    explain:
      "FCP's own check got through the front but the node behind it did not answer, so this is an outage, not a block. A new front would fail the same way, so nothing is replaced.",
    fix: 'Check the node and its network. Replacement starts again on its own once the node answers.',
  },
  protocol_level_block: {
    label: 'Connection type looks blocked',
    explain:
      'Every address in use is blocked in the same countries, and a new one was blocked there too, so the connection type itself looks blocked. FCP tries one new address again each day.',
  },
  protocol_level_untested: {
    label: 'Cannot test a new address',
    explain:
      'Every address in use is blocked in the same countries. FCP tries one new address only if it can test it from there first, and the checks from each country are off.',
    fix: 'Turn on the checks from each country under Settings.',
  },
  own_pool: {
    label: 'Country on its own addresses',
    explain:
      'Every report of this block comes from countries on their own addresses on this node, so the shared address is not replaced for them.',
  },
  outside_audience: {
    label: 'Blocked only outside its countries',
    explain:
      'This address is only for some countries, and every block report comes from elsewhere, so it is not replaced.',
  },
  country_scoped: {
    label: 'Routed around by country',
    explain:
      'Members where the reports come from already get another working address, so this one is not replaced for everyone.',
  },
  // Probe evidence for an address blocked since its first check (sustained unreachability).
  never_reached: {
    label: 'Never reached from there',
    explain:
      "Checks from several networks in that country have never reached this address over hours, while the node's other addresses get through, so it counts as blocked there.",
    fix: 'Replace it, or mark the country if you know better.',
  },
  country_wide: {
    label: 'Everything fails there at once',
    explain:
      'Every address fails at once from the reporting countries, which points at an outage or a problem with the checks, so nothing is replaced.',
  },
  no_load_signal: {
    label: 'No load signal',
    explain:
      'This node kind reports no user load, so the detector uses reports and reachability checks only.',
  },
  // A load balancer applies each change after the call answers (Scaleway): every step waits for it.
  lb_busy: {
    label: 'Load balancer still applying',
    explain:
      'The load balancer was still applying an earlier change, so nothing was sent yet. The step runs again once it is ready.',
  },
  lb_unusable: {
    label: 'Load balancer unusable',
    explain:
      'The load balancer is stuck in an error, lock, stopped or deleting state and will not apply anything. What was built is kept.',
    fix: "Look at the load balancer in the provider's console, then delete this address and try again.",
  },
  lb_settle_timeout: {
    label: 'Load balancer never finished',
    explain:
      'The load balancer was still applying a change 15 minutes after it was sent. What was built is kept.',
    fix: "Look at the load balancer in the provider's console, then delete this address and try again.",
  },
  // A guided run's run event: an unreachable new address was saved again at its provider once.
  reapplied: {
    label: 'Saved the address again',
    explain:
      'The new address was unreachable from outside, so FCP saved its configuration again unchanged and is checking it afresh.',
  },
  // A provider refused a create for good (a 4xx such as a validation error): retrying cannot help.
  create_refused: {
    label: 'Create refused',
    explain:
      "The provider refused to create this with FCP's settings, so a retry would fail the same way, and this node's automatic work uses another location for a while.",
    fix: "Read the provider's reason and fix the quota, location or template setting it names. Delete the address afterwards if FCP did not remove it.",
  },
  // A create answered 401 on every try: about the account's credential, not the request.
  create_unauthorized: {
    label: 'Sign-in refused',
    explain:
      "The provider refused this account's token each time FCP asked it to create this, over about five minutes, so this node's automatic work leaves the location alone for an hour.",
    fix: "Test the account's credentials. If they pass, check that the token may create things and the provider's status page, then replace the address again.",
  },
  // Gcore Advanced DDoS protection (gcoreDdos.ts): a provisioning step's stop codes
  // (template `Required`), and the edge page's refusals.
  ddos_unavailable: {
    label: 'No DDoS protection here',
    explain: "The provider's region this address is in does not offer Advanced DDoS protection.",
    fix: 'Use a location in a region that offers it, or set DDoS protection to "On where the region offers it".',
  },
  ddos_no_templates: {
    label: 'No DDoS protection profiles',
    explain: 'The region lists no DDoS protection profiles for the address.',
    fix: 'Ask the provider to enable Advanced DDoS protection for the account, or set DDoS protection to Off.',
  },
  ddos_template_required: {
    label: 'Pick a DDoS protection profile',
    explain: 'The region lists more than one DDoS protection profile and the template names none.',
    fix: "Name one in the template's DDoS protection profile setting. An address's DDoS card lists the region's profiles.",
  },
  ddos_template_unknown: {
    label: 'DDoS protection profile not found',
    explain:
      'The region has no DDoS protection profile with the name or number the template gives.',
    fix: "Check the template's DDoS protection profile against the region's list on an address's DDoS card.",
  },
  ddos_template_needs_fields: {
    label: 'Profile needs settings',
    explain:
      'The DDoS protection profile has required settings without a default, which FCP has no values for.',
    fix: "Pick another profile, or set this one up in the provider's console.",
  },
  ddos_refused: {
    label: 'DDoS protection refused',
    explain:
      'The provider refused DDoS protection for the address, so a retry would fail the same way.',
    fix: "Read the provider's reason, then fix the account, quota or profile it names.",
  },
  ddos_create_failed: {
    label: 'DDoS protection not created',
    explain: 'The provider could not create DDoS protection for the address.',
    fix: "Look at DDoS protection in the provider's console, then try again.",
  },
  ddos_activate_failed: {
    label: 'DDoS protection not turned on',
    explain: 'DDoS protection was created but the provider could not turn it on.',
    fix: "Look at DDoS protection in the provider's console, then turn it on from the address's DDoS card.",
  },
  ddos_task_failed: {
    label: 'Provider could not apply it',
    explain: 'The provider started the change but it failed on their side.',
    fix: "Look at DDoS protection in the provider's console, then try again.",
  },
  ddos_no_lb: {
    label: 'No load balancer yet',
    explain:
      'The address has no load balancer recorded, so there is nothing for DDoS protection yet.',
  },
  ddos_no_address: {
    label: 'No public IPv4',
    explain: 'The load balancer has no public IPv4 address for DDoS protection.',
  },
  ddos_unsupported: {
    label: 'No DDoS protection at this provider',
    explain: "FCP cannot manage DDoS protection at this address's provider.",
  },
  'edge.ddos_not_live': {
    label: 'Address not up',
    explain:
      'DDoS protection changes only on an address that is up: being checked, live, retiring or held.',
  },
  // A provider refused the arguments of an address allocation (a 400): retrying cannot help.
  ip_allocation_refused: {
    label: 'Address allocation refused',
    explain:
      'The provider refused the request for a new address, so a retry would fail the same way.',
    fix: "Check the location's Project id, and that the API key may create addresses in that project, then try again.",
  },
  // Why a node's transports have no backup at another provider (`reduced_resilience`).
  one_group: {
    label: 'One provider',
    explain: 'Every location that carries these transports is at one provider.',
    fix: "Add a location of another provider to this node: another provider's load balancer works for these transports.",
  },
  second_cdn_needed: {
    label: 'Needs a second CDN',
    explain:
      'Only a CDN can front these transports, and every location that carries them is at one CDN.',
    fix: 'Add a second CDN account, at a provider other than the one in use, and a zone of it to this node.',
  },
  version_invalid: {
    label: 'Configuration refused',
    explain:
      'The provider refused the configuration FCP generated for this front, so it never went live and a retry would fail the same way.',
    fix: "Open the front's service at the provider, where its draft version shows why, then delete the front.",
  },
  // CloudFront answers (the adapter's short codes and AWS exception names).
  alias_in_use: {
    label: 'Front hostname taken',
    explain: 'Another CloudFront distribution, in any AWS account, already serves this hostname.',
    fix: 'Delete this front and front the node again to get a new hostname.',
  },
  distribution_disabled: {
    label: 'Distribution disabled',
    explain:
      'The front’s CloudFront distribution was disabled outside FCP, so it carries no member traffic.',
    fix: 'Enable it again at the provider, or delete the front and build a new one.',
  },
  origin_request_policies_full: {
    label: 'No room in the policies',
    explain:
      'Every CloudFront request policy FCP may use in this AWS account serves 100 distributions, and the account is at its limit of 20 policies.',
    fix: 'Delete fronts this account no longer needs, or remove custom request policies nothing uses.',
  },
  certificate_listing_truncated: {
    label: 'Too many certificates',
    explain:
      'The AWS account has more ACM certificates than FCP reads at once, so it cannot tell whether the zone has its wildcard and orders none.',
    fix: 'Delete certificates nothing uses in us-east-1, then try again.',
  },
  distribution_shared: {
    label: 'Distribution serves other hostnames',
    explain:
      'This CloudFront distribution serves other hostnames too, and FCP deletes what it imports.',
    fix: "Import a distribution that serves only this front's hostname.",
  },
  invalid_viewer_certificate: {
    label: 'Certificate refused',
    explain:
      "CloudFront refused the front's certificate: it is not issued yet or does not cover the front's hostname.",
    fix: 'Check the zone’s shared certificate on the account page, then try again.',
  },
  invalid_client_token_id: {
    label: 'Access key unknown',
    explain: 'AWS does not know this access key id: it was deleted, or never existed.',
    fix: 'Create an access key for the IAM user and enter both halves again.',
  },
  signature_does_not_match: {
    label: 'Secret key wrong',
    explain: 'AWS knows the access key id, but the secret access key does not belong to it.',
    fix: 'Enter the secret that was shown with this access key, or create a new key.',
  },
  unrecognized_client_exception: {
    label: 'Access key unknown',
    explain: 'ACM does not recognise this access key.',
    fix: 'Create an access key for the IAM user and enter both halves again.',
  },
  access_denied: {
    label: 'Not allowed',
    explain: 'The IAM user may not call every CloudFront action FCP uses.',
    fix: 'Add the CloudFront actions the account form lists to the IAM user’s policy, then test again.',
  },
  access_denied_exception: {
    label: 'Not allowed',
    explain: 'The IAM user may not call every ACM action FCP uses in us-east-1.',
    fix: 'Add the ACM actions the account form lists to the IAM user’s policy, then test again.',
  },
  // Tencent EdgeOne answers (providers/edgeone/sdk.ts EDGEONE_ERROR_CODES) and its checks.
  permission_missing: {
    label: 'Permission missing',
    explain:
      "The CAM sub-user may not call one of the EdgeOne actions FCP uses. The provider's answer names the action.",
    fix: "Add that teo action to the sub-user's policy (the EdgeOne section of the docs lists them all), then test again.",
  },
  plan_limit: {
    label: 'Plan limit reached',
    explain:
      "The zone's EdgeOne plan does not allow this: too many domains or rules, a feature the plan lacks, or a plan that expired or is not bound to the zone.",
    fix: "Read the provider's answer, then delete fronts the zone no longer needs, renew the plan, or move to a plan that allows it.",
  },
  icp_filing_required: {
    label: 'ICP filing needed',
    explain:
      'The zone serves the Chinese mainland, which needs an ICP filing the domain does not have.',
    fix: "Set the zone's service area to outside the Chinese mainland at the provider, or use a zone that has a filing.",
  },
  domain_taken_elsewhere: {
    label: 'Name used by another account',
    explain: 'Another Tencent Cloud account has this hostname on EdgeOne.',
    fix: 'Delete this front and front the node again to get a new hostname.',
  },
  dns_record_exists: {
    label: 'Name already has a record',
    explain: "The zone already holds a record at the front's hostname that FCP did not write.",
    fix: 'Remove that record if nothing uses it, or delete this front and front the node again.',
  },
  tls_waiting_for_dns: {
    label: 'Waiting for the name',
    explain:
      "EdgeOne issues its free certificate only once the front's hostname points at EdgeOne.",
    fix: 'Nothing to do while DNS catches up. If it lasts, check the CNAME in the DNS account.',
  },
  rate_limited: {
    label: 'Too many calls',
    explain: 'The provider asked FCP to slow down. The call is tried again.',
  },
  provider_busy: {
    label: 'Provider busy',
    explain: 'Another change to the zone was still being applied. The call is tried again.',
  },
  provider_error: {
    label: 'Provider error',
    explain: 'The provider failed on its side. The call is tried again.',
  },
  zone_area_mismatch: {
    label: 'Zone serves another area',
    explain:
      "The EdgeOne zone's service area is not the one the template asks for. FCP never changes a zone's area.",
    fix: "Set the template's Service area to the zone's, or change the zone's area at the provider.",
  },
  zone_needs_dns_account: {
    label: 'Needs a DNS account',
    explain:
      "This EdgeOne zone is connected by CNAME, so each front's CNAME goes in a DNS account's zone of the same domain.",
    fix: 'Add the location again with the DNS account and its zone for this domain.',
  },
  // Cloudflare Spectrum with a Worker origin (providers/cloudflareSpectrum.ts).
  spectrum_one_port: {
    label: 'One port only',
    explain:
      'A Spectrum application forwards one TCP port to one node, and this address asked for more transports or members.',
    fix: 'Give the transport its own address.',
  },
  origin_port_blocked: {
    label: 'Port a Worker cannot reach',
    explain:
      'Cloudflare Workers may not connect to this node port (25), so a Spectrum address would take connections and fail every one.',
    fix: 'Serve the transport on another node port.',
  },
  worker_origin_missing: {
    label: 'Forwarding Worker gone',
    explain:
      'The Spectrum application is there, but Cloudflare says its forwarding Worker is not, so every connection fails.',
    fix: 'Replace the address. FCP uploads a new Worker with the new one.',
  },
  worker_origin_unknown: {
    label: 'Forwarding Worker unconfirmed',
    explain: "Cloudflare could not say whether the application's forwarding Worker is there.",
    fix: 'Nothing to change if the next look confirms it.',
  },
  zone_plan_free: {
    label: 'Zone on the Free plan',
    explain: 'A Free zone takes no Spectrum Worker application.',
    fix: 'Move the zone to Pro or Business, or pick another zone.',
  },
  zone_account_unknown: {
    label: 'Zone has no account',
    explain:
      "Cloudflare did not say which account the zone belongs to, so FCP cannot tell where the zone's forwarding Worker must live.",
    fix: 'Check that the token can read the zone, then try again.',
  },
  worker_tag_unknown: {
    label: 'Worker id missing',
    explain:
      'The forwarding Worker was uploaded, but Cloudflare did not give its id, which the application needs as its target.',
    fix: 'Try again. If it repeats, check the Worker in the Cloudflare dashboard.',
  },
  dns_lookup_failed: {
    label: 'Address lookup failed',
    explain: "Asking Cloudflare's resolver for the application's addresses failed.",
    fix: 'Nothing to change if it passes on the next look. If it repeats, check that the zone is active.',
  },
  addresses_not_resolved: {
    label: 'Addresses not out yet',
    explain:
      "The application exists, but its name does not point at Cloudflare's Spectrum address yet, so there is nothing to put in use.",
    fix: 'Wait a minute. Cloudflare usually answers within seconds of the application being made.',
  },
  zone_dns_at_edgeone: {
    label: 'DNS is at EdgeOne',
    explain:
      "EdgeOne hosts this zone's DNS, so it writes each front's record itself and the DNS account would never be used.",
    fix: 'Add the location again without a DNS account.',
  },
  zone_access_unsupported: {
    label: 'Zone access not supported',
    explain:
      'This EdgeOne zone is connected neither by its name servers nor by CNAME, so FCP cannot point names at it.',
    fix: 'Use a zone added to EdgeOne by name servers or by CNAME.',
  },
  domain_restricted: {
    label: 'Front restricted',
    explain:
      'EdgeOne restricts this front somewhere, for a missing ICP filing or a government order.',
    fix: "Check the domain at the provider. Keep the zone's service area outside the Chinese mainland.",
  },
  cname_pending: {
    label: 'Waiting for a CNAME',
    explain: 'EdgeOne has not named the CNAME target for the new front yet. The step tries again.',
  },
  // Google Project Shield (providers/projectShield.ts) and its checks.
  shield_recaptcha_on: {
    label: 'reCAPTCHA is on',
    explain:
      "The Project Shield site challenges visitors with reCAPTCHA. A member's app is not a browser and cannot pass it, so nothing gets through.",
    fix: 'Turn reCAPTCHA off in the Project Shield dashboard, under Defenses, then check the location again.',
  },
  shield_address_missing: {
    label: 'Site address missing',
    explain: "The location does not name the site's Project Shield address.",
    fix: 'Add a location with the IPv4 address the Project Shield dashboard shows for the site.',
  },
  shield_site_missing: {
    label: 'Site id missing',
    explain: 'The account names no Project Shield site.',
    fix: 'Enter the site id: the number in the API URLs on the site API Control page.',
  },
  hostname_not_in_zone: {
    label: 'Hostname outside the zone',
    explain: "The hostname is not one label under this location's zone.",
    fix: 'List hostnames like name.example.org, directly under the zone.',
  },
  // LocalToNet tunnels (providers/localtonet.ts): a tunnel served by an agent on the node.
  agent_not_connected: {
    label: 'Waiting for the node',
    explain:
      'The tunnel is made, but the LocalToNet agent on the node is not connected, so nothing reaches the node through it yet.',
    fix: 'Open the address and run the command it shows on the node. A node needs it once.',
  },
  port_not_assigned: {
    label: 'No port yet',
    explain: 'LocalToNet has not given the tunnel its public port yet.',
    fix: 'Wait a minute. If it stays, check the tunnel in the LocalToNet dashboard.',
  },
  port_not_reserved: {
    label: 'Port not kept',
    explain:
      'The tunnel keeps no fixed public port, so it would get a new one each time the agent restarts.',
    fix: 'Add balance to the LocalToNet account (a tunnel made on the free plan never keeps its port), then replace the address.',
  },
  tunnel_stopped: {
    label: 'Tunnel stopped',
    explain:
      'The tunnel was stopped at LocalToNet. LocalToNet stops tunnels when the balance runs out.',
    fix: 'Add balance to the LocalToNet account, then replace the address.',
  },
  tunnel_not_started: {
    label: 'Tunnel not started',
    explain: 'The tunnel is made but not started yet.',
    fix: 'Wait for the next step.',
  },
  agent_token_missing: {
    label: 'No node token',
    explain: 'FCP holds no LocalToNet token for this node yet, so it cannot make the tunnel.',
    fix: 'Try again: the first step makes the token.',
  },
  agent_token_unkept: {
    label: 'Token not kept',
    explain: 'LocalToNet made a token but FCP had nowhere to keep it.',
    fix: 'Try again. Delete unused fcp-agent tokens in the LocalToNet dashboard.',
  },
  address_unknown: {
    label: 'No address yet',
    explain: 'LocalToNet has not said which public address the tunnel is on.',
    fix: 'Wait a minute. If it stays, check the tunnel in the LocalToNet dashboard.',
  },
  // --- published pool (reserved allocation, capacity, rebalance) -------------------------
  pool_full: {
    label: 'Pool full',
    explain: 'Every pool slot of this node is taken.',
    fix: 'Raise the number of addresses in use on the node, or take an address out of use first.',
  },
  pool_reserved: {
    label: 'Slot held',
    explain:
      'The free pool slots are held for a transport with no address in use, or a location in the provider set with nothing in use, so this address stays a spare.',
    fix: 'Replace an address in use with it, put an address in use where one is missing, or remove that location from the provider set.',
  },
  location_untrusted: {
    label: 'Missing location not trusted yet',
    explain:
      'The free pool slots are held for a location with no tested address, where upkeep adds none, so an address elsewhere stays a spare.',
    fix: 'Add a spare in that location and test it, and it goes into use.',
  },
  pool_raised: {
    label: 'Pool size raised',
    explain:
      'The addresses wanted in use were raised so every deployed transport has a slot of its own.',
  },
  listener_cap: {
    label: 'Transport cap reached',
    explain:
      'A node can carry at most eight deployed, enabled transports, and this would be the ninth.',
    fix: 'Retire or disable a transport you do not need, or register the transport on another node.',
  },
  pool_below_coverage: {
    label: 'Pool below coverage',
    explain:
      'The addresses wanted in use cannot go below the number of deployed, enabled transports.',
    fix: 'Retire or disable a transport first, then lower the addresses wanted in use.',
  },
  pool_follows_locations: {
    label: 'Set by its locations',
    explain:
      'This node keeps as many addresses in use as its locations ask for: at least one in each, more where a location has its own count. It has no total of its own.',
    fix: "To keep more addresses somewhere, raise that location's count. To keep fewer, take the extra addresses out of use; lowering a count alone does not remove them.",
  },
  no_duplicate: {
    label: 'Nothing to rebalance',
    explain:
      "Every address in use is its transport's template address, so there is no extra one to take out of use.",
    fix: 'Raise the number of addresses in use, or retire a transport you do not need.',
  },
  setup_owned: {
    label: 'Owned by a setup run',
    explain: 'A guided setup owns this node, so automatic replacement leaves it alone.',
    fix: 'Finish or cancel the setup run.',
  },
  not_live: {
    label: 'Not live yet',
    explain:
      'No setup run is working on this node, but it never went live, so automatic replacement leaves it alone.',
    fix: 'Go live from the node page, or front it again.',
  },
  // A guided run's event: it parked at publish until the enrolled node is approved.
  publish_held: {
    label: 'Waiting for go-live approval',
    explain: 'Every address is tested. Going live waits for your approval of the node.',
    fix: 'Approve go-live.',
  },
  // --- operations safety: attention, the fleet guards, delivery refusals ------------------
  fleet_brake: {
    label: 'Automatic replacement held',
    explain:
      'Many nodes look blocked at once, which points at a provider or protocol block, so FCP holds all automatic replacement.',
    fix: 'Check reachability and the reports. It releases by itself once fewer nodes look blocked.',
  },
  fleet_rotation_cap: {
    label: 'Daily replacement cap reached',
    explain:
      'Automatic replacements across all nodes reached the cap for today, so more wait until tomorrow (UTC).',
    fix: 'Raise the fleet cap under Settings if these replacements are expected.',
  },
  fleet_daily_cap: {
    label: 'Fleet daily cap reached',
    explain: 'The cap on automatic replacements across all nodes is used up for today.',
    fix: 'Wait for tomorrow (UTC), or raise the cap under Settings.',
  },
  outside_approved_shape: {
    label: 'Outside the approved setup',
    explain:
      'No account or spare fits what this node was approved for, so nothing is in use without a new review.',
    fix: 'Review the node and approve it again with the account it should use.',
  },
  rotation_stuck: {
    label: 'Replacement stuck',
    explain:
      'An address replacement has run for over an hour, so a provider or the backend may not be answering.',
    fix: 'Open the node to see the step it is waiting on.',
  },
  account_api_failing: {
    label: 'Provider not answering',
    explain:
      'Several calls in a row to this provider account failed, so new addresses, health checks and clean-ups stall.',
    fix: 'Check the provider status and the account credentials, then test them.',
  },
  health_stale: {
    label: 'Health not refreshed',
    explain:
      'FCP could not refresh the health of some live addresses of this account for over an hour.',
    fix: 'Open the account: the provider may be refusing the reads.',
  },
  billable_idle: {
    label: 'Paid for, serving nobody',
    explain:
      'Paid addresses serve no member until you act, because the node is paused for safety or an address waits for you.',
    fix: 'Resolve the pause or the address so the resources are used or removed.',
  },
  delivery_refusals: {
    label: 'Members refused',
    explain:
      'Members fetched their subscription in the last hour and got nothing usable, counted by reason.',
    fix: 'Check the reasons: a switch that is off, an empty pool or a node not live. An app with no connection needs another app, not another address.',
  },
  family_rule_disabled: {
    label: 'Apps switched off',
    explain:
      'Some apps have their render rule off, so members using them get nothing from a fronted node.',
    fix: 'Turn those apps back on under Settings, unless that is intended.',
  },
  node_ready_to_protect: {
    label: 'Node ready to front',
    explain: 'An enrolled node is ready, and nothing fronts it until you start.',
    fix: 'Start fronting it.',
  },
  node_awaiting_approval: {
    label: 'Waiting for your approval',
    explain: 'A node is tested and goes live only once you approve it.',
    fix: 'Open the node and approve go-live.',
  },
  node_mode_disabled: {
    label: 'Live node nobody can pick',
    explain:
      'A node is live, but the connection mode it serves is turned off, so no member is given it.',
    fix: 'Turn the mode on in Connection modes, unless that is intended.',
  },
  node_gated: {
    label: 'Node not live',
    explain:
      'The member is on a node that is not live yet, or is closed for maintenance, so nothing is handed out for it.',
  },
  node_unprotected: {
    label: 'Node not fronted',
    explain:
      'The member is on a freedom mode and their node is not fronted, so nothing is handed out for it.',
    fix: 'Front the node.',
  },
  // --- freedom modes only through edges (a node held back from a freedom mode's members) ---
  freedom_node_withheld: {
    label: 'Freedom node held back',
    explain:
      'This freedom-mode node has no live address, and freedom members only get fronted nodes.',
  },
  withheld_unmanaged: {
    label: 'Not enrolled or fronted',
    explain: 'FCP does not manage this node and nothing fronts it.',
    fix: "Front the node, or take it out of the freedom mode's groups.",
  },
  withheld_unprotected: {
    label: 'Not fronted yet',
    explain: 'The node is enrolled, but nothing fronts it.',
    fix: 'Front the node.',
  },
  withheld_no_edge: {
    label: 'No live address',
    explain: 'The node is fronted, but none of its addresses of the kind the mode needs is live.',
    fix: 'Put a tested address in use on the node.',
  },
  withheld_direct_mode: {
    label: 'Mode set up direct',
    explain:
      "The node's mode is a Freedom mode, but its backend sets it up direct, so nothing fronts its nodes.",
    fix: 'Move the mode to another group in Connection modes, or move its members to a fronted mode.',
  },
  policy_moved: {
    label: 'Changed while answering',
    explain:
      'The delivery policy changed while the answer was being built, so it was not sent. The next refresh gets the current one.',
  },
  account_spend_cap: {
    label: 'Monthly spend cap reached',
    explain:
      "This account's monthly estimate has reached the spend cap set on it, so FCP creates no new address in it.",
    fix: 'Raise the cap on the account, or remove addresses it no longer needs.',
  },
  account_spend_cap_reached: {
    label: 'Over the monthly spend cap',
    explain: 'A new address here would take the account past the monthly spend cap set on it.',
    fix: 'Raise the cap on the account, pick another account, or remove an address.',
  },
  // a transport scoped to a network (docs/edges.md "Networks")
  off_network: {
    label: 'Not on the transport’s network',
    explain:
      "This transport's SNIs are sites on one network, so only addresses on that network may front it, and this one is not or its network is unknown.",
    fix: 'Pick a location on that network, or set the location’s network on its provider account.',
  },
  sni_family_thin: {
    label: 'Few SNIs in a list',
    explain:
      'An SNI list a transport uses has fewer than three active SNIs that pass their cover site check, so it runs out fast.',
    fix: "Open the list and find more SNIs in its cover site's certificate, certificate logs or sites on its network.",
  },
  edge_off_network: {
    label: 'Address off its network',
    explain:
      'An address in use on a network-scoped transport is not on that network, so its SNI and address point at two networks.',
    fix: 'Replace the address with one from a location on the network.',
  },
  list_address_left: {
    label: 'Address left a country list',
    explain:
      "A country's list of what works held this address and its newest version does not, so members there may no longer reach it.",
    fix: 'Open the address and replace it with one the list holds, or press Seen it if the list is wrong.',
  },
  network_no_ranges: {
    label: 'Network has no ranges',
    explain:
      "The transport's network has no address ranges now, so no address in use can be shown to be on it.",
    fix: 'Read the network’s ranges again, check its ASNs, or add ranges by hand.',
  },
  // a price read (`plansError` on a location)
  plan_list_unreadable: {
    label: 'Plan list unreadable',
    explain:
      "The provider's load balancer plan list could not be read, so no size or price was taken.",
    fix: 'Refresh prices later. The location keeps the plans and prices it read before.',
  },
  schema_mismatch: {
    label: 'Answer not understood',
    explain: "The provider's answer was not in the shape FCP reads, so nothing was taken from it.",
  },
  account_budget_unlimited: {
    label: 'No daily spending limit',
    explain:
      'A daily allocation budget of 0 means no limit, so a runaway loop could create billable resources without bound.',
    fix: 'Set a daily allocation budget on the account.',
  },
  reality_key_changed: {
    label: 'Node key changed',
    explain:
      "The node's REALITY key or its settings changed since this address was tried, so the new key is unproven through it.",
    fix: 'Try the address again from a client with the new key.',
  },
  family_disabled: {
    label: 'Apps switched off',
    explain:
      'The render rule for these apps is off, so members using them get nothing from a fronted node.',
    fix: 'Turn those apps on under Settings.',
  },
  // --- settings notices (a save answers with them; nothing was refused) ------------------
  drain_below_refresh: {
    label: 'Retiring shorter than refreshes',
    explain:
      'A replaced address is removed before apps that refresh at the interval get two chances to move.',
    fix: 'Keep the retiring time at two refresh intervals or more, or shorten the refresh interval.',
  },
  burned_drain_below_refresh: {
    label: 'Blocked address kept too briefly',
    explain:
      'An address replaced as blocked is removed before apps outside the blocking country have refreshed to the new one.',
    fix: 'Keep the retiring time of a blocked address at one refresh interval plus 30 minutes or more.',
  },
} as const satisfies Record<KnownCode, CodeCopy> & Record<string, CodeCopy>;

// --- discovered transports that cannot become listeners --------------------------------------
// Why a backend transport found on the node was left out of the protection plan
// (`INBOUND_UNSUPPORTED_CODES`). Kept apart from the flat table above: these words are
// generic nouns, and a future status code with the same name must not inherit them.
export const INBOUND_UNSUPPORTED_COPY: Record<InboundUnsupportedCode, CodeCopy> = {
  inactive: {
    label: 'Not served by this node',
    explain: 'The transport is in the config profile but the node does not have it active.',
    fix: 'Enable it on the node in the backend if members should use it.',
  },
  loopback: {
    label: 'Reached only inside the node',
    explain:
      'The transport listens on loopback, so a provider address cannot dial it. Something on the node, usually a TLS terminator, forwards outside connections to it.',
    fix: 'Add the transport with the port and stream type the terminator exposes, or make the transport listen publicly with its own TLS.',
  },
  tag: {
    label: 'Transport name cannot be bound',
    explain:
      "The transport's name has characters a backend Host cannot bind to. Only letters, digits and underscores work.",
    fix: 'Rename the transport in the config profile.',
  },
  protocol: {
    label: 'Protocol not supported',
    explain: 'Addresses carry only VLESS, Trojan and Shadowsocks.',
  },
  transport: {
    label: 'Transport not supported',
    explain: 'Addresses carry only raw TCP, WebSocket, HTTP Upgrade, gRPC and XHTTP streams.',
  },
  security: {
    label: 'Security layer not supported',
    explain: 'Addresses carry only REALITY, TLS and plain transports.',
  },
  invalid: {
    label: 'Transport cannot be described',
    explain:
      'The transport looks supported, but FCP could not read its settings. The detail says why.',
    fix: 'Check the port, the REALITY target and the SNIs in the config profile.',
  },
};

// --- FCP's own client check ------------------------------------------------------------------
// What one check of an address found (docs/edges.md "FCP's own client check"): the
// verdict, each engine's session, or why no verdict was reached. Kept apart from the
// flat table: `timeout`, `refused` and `busy` are generic words elsewhere.
export const CLIENT_CHECK_ENGINE_LABELS: Record<ClientCheckEngine, string> = {
  'sing-box': 'sing-box',
  xray: 'Xray',
  mihomo: 'Mihomo',
};

export const CLIENT_CHECK_COPY: Record<
  ClientCheckVerdict | ClientCheckSessionCode | ClientCheckUncheckedCode,
  CodeCopy
> = {
  passed: {
    label: 'Works',
    explain: 'Every client connected through this address and came out of the node.',
  },
  passed_with_refusals: {
    label: 'Works like the others',
    explain:
      "At least one client connected, and the others are refused through the transport's other addresses too, so the node refuses them, not this address.",
  },
  address_failed: {
    label: 'Does not work',
    explain:
      "A client did not get through this address, though it gets through the transport's other addresses where there are any.",
    fix: 'Replace the address, or check it again in a few minutes if it was just created.',
  },
  egress_mismatch: {
    label: 'Reaches another node',
    explain:
      'A client connected, but its traffic left from another node, so the load balancer forwards somewhere else.',
    fix: "Check the address's forwarding target at the provider, then check it again.",
  },
  node_unreachable: {
    label: 'Node not reached',
    explain:
      "No client got through this address or the transport's other addresses, so the check cannot tell the address from the node.",
    fix: 'Check that the node is up and its transport answers, then check again.',
  },
  ok: { label: 'Connected', explain: 'The client connected and fetched the egress page.' },
  reality_refused: {
    label: 'Refused by REALITY',
    explain:
      'REALITY sent this client to its target instead of letting it in. It refuses this client version, or the key or SNI does not match.',
    fix: 'For sing-box, set minClientVer to 1.8.1 in the transport and keep the node on Xray 26.7.28 or older.',
  },
  tls_failed: {
    label: 'TLS failed',
    explain: 'The TLS handshake through the address failed.',
  },
  timeout: { label: 'Timed out', explain: 'Nothing answered through the address in time.' },
  refused: { label: 'Connection refused', explain: 'The address refused the connection.' },
  reset: { label: 'Connection dropped', explain: 'The connection was closed during the session.' },
  unreachable: { label: 'No route', explain: 'There is no route to the address.' },
  egress_unreadable: {
    label: 'Egress page unreadable',
    explain: 'The client connected, but the egress page did not answer with an address.',
  },
  config_refused: {
    label: 'Client refused the settings',
    explain: 'The client would not start with the settings built from the test link.',
  },
  session_failed: { label: 'Session failed', explain: 'The session failed for another reason.' },
  not_configured: {
    label: 'Not set up',
    explain: 'This deployment has no client-check service (EDGE_CLIENT_CHECK_SECRET is not set).',
  },
  unavailable: {
    label: 'Check client not answering',
    explain: 'The client-check service did not answer.',
  },
  unauthorized: {
    label: 'Secrets differ',
    explain: "The client-check service refused the request: its secret is not the deployment's.",
  },
  busy: { label: 'Check client busy', explain: 'Another check was running. Try again.' },
  link_unavailable: {
    label: 'No test link',
    explain: 'The test link of this address could not be built, so there was nothing to check.',
  },
  no_engine: {
    label: 'No client for this transport',
    explain: 'Neither sing-box nor Xray speaks this transport as the test link describes it.',
  },
  not_l4: {
    label: 'Checked by its proof',
    explain: 'A CDN front is checked by its own end-to-end proof, not by this check.',
  },
  out_of_time: {
    label: 'Ran out of time',
    explain:
      'The check took too long to run every client, from slow sessions or another check ahead of it.',
    fix: 'Check again in a minute.',
  },
};

export function inboundUnsupportedCopy(code: string): CodeCopy {
  const known = (INBOUND_UNSUPPORTED_COPY as Record<string, CodeCopy>)[code];
  return (
    known ?? {
      label: humanizeCode(code),
      explain: `The transport was skipped: ${humanizeCode(code)}.`,
    }
  );
}

// --- refusal codes ---------------------------------------------------------------------------
// What a mutation is refused with (`edge.<code>` on the wire, keyed bare here) that no status
// vocabulary above carries. An error line shows these as `explain` + `fix` (lib/edgeErrors.ts),
// so both read as full sentences on their own. `throttled` words a rate-limited call (HTTP 429).
const REFUSAL_COPY = {
  freedom_confirm_required: {
    label: 'Confirm what it closes',
    explain: 'Turning this on would stop handing some members their node.',
    fix: 'Look at what it closes, then confirm.',
  },
  host_adopt_required: {
    label: 'Hosts not adopted yet',
    explain: 'FCP can only take over the Hosts once it has adopted every one of them.',
    fix: 'On the Transports tab, use "Adopt a Host" on each transport with a backend Host, then switch again.',
  },
  host_adopt_mismatch: {
    label: 'Host does not fit',
    explain: 'That Host does not fit this transport.',
    fix: 'Pick a Host that carries this transport and dials one of its addresses in use.',
  },
  listener_in_use: {
    label: 'Transport still in use',
    explain: 'Addresses still use this transport.',
    fix: 'Destroy or delete those addresses first (Addresses tab), then try again.',
  },
  needs_rotation: {
    label: 'Needs a replacement',
    explain: "Putting this in use as its transport's first address means writing the backend Host.",
    fix: 'Use Put it in use, so a run does the switch.',
  },
  origin_address_locked: {
    label: 'Node address locked',
    explain: 'Addresses still dial this node address.',
    fix: 'Retire or destroy every address of the node before changing it.',
  },
  match_rule_overlap: {
    label: 'Match rules overlap',
    explain: 'Another transport of this node would match the same subscription entries.',
    fix: 'Give each transport its own match rule.',
  },
  node_already_bound: {
    label: 'Node already fronted',
    explain: 'This node is already fronted.',
  },
  mode_groups_unknown: {
    label: 'Mode groups not read yet',
    explain: "FCP could not read the backend's mode groups yet, so it makes no test account.",
    fix: 'It retries by itself. If it keeps waiting, check that the backend answers.',
  },
  no_group_holds_transports: {
    label: 'A transport in no group',
    explain:
      "A transport this fronting covers is in no mode group on the backend, so FCP's test account cannot reach it.",
    fix: 'Put the transport in a mode group on the backend, or choose the mode whose group the test account should use.',
  },
  node_mode_direct: {
    label: "Node's mode is direct",
    explain:
      'Members reach a node of this mode at its own address, so a node could never be approved to go live in it.',
    fix: 'Give the node a fronted mode first, then front it.',
  },
  origin_deleting: {
    label: 'Old fronting still going',
    explain: "The node's earlier fronting is still being removed.",
    fix: "Wait until it is gone from the node's Addresses, then front the node again.",
  },
  test_link_unavailable: {
    label: 'New address cannot be tested',
    explain:
      "No Host dials the node at its own address, and FCP cannot build this transport's entry from the node.",
    fix: "Add a Host at the node's own address for this transport, or pick a CDN location.",
  },
  server_already_bound: {
    label: 'Backend already fronted',
    explain: 'Another fronted node already covers this backend.',
  },
  throttled: {
    label: 'Asked too often',
    explain: 'That was asked too often, and this call is rate limited.',
    fix: 'Wait a minute and try again.',
  },
  verification_stale: {
    label: 'Configuration changed',
    explain: 'The address or its transport changed since this test link was shown.',
    fix: 'Fetch the test link again and retest the address.',
  },
  l7_proof_required: {
    label: 'Proven automatically',
    explain: 'A CDN front is verified by its own end-to-end proof, not by hand.',
  },
  restore_in_progress: {
    label: 'Restore in progress',
    explain:
      'This node is putting its direct addresses back, so new workflows, hides and pool changes wait.',
    fix: 'Let the restore finish, then try again.',
  },
  restore_not_running: {
    label: 'Nothing to skip',
    explain: 'No removal is running on this node any more, so there is no direct check to skip.',
    fix: 'Refresh the node page to see where it stands.',
  },
  restore_not_held_at_direct: {
    label: 'Not at the direct check',
    explain: 'Only a removal held at the direct check can skip it.',
    fix: 'Wait until the node page shows the removal at the direct check, then try again.',
  },
  plan_changed: {
    label: 'Node changed since setup',
    explain:
      'The transports on this node differ from the ones the earlier setup covered, so the run cannot resume safely.',
    fix: 'Remove fronting from the node, then front it again.',
  },
  consent_withdrawn_hidden: {
    label: 'Host already hidden',
    explain:
      'A host you removed from the approval was already hidden, and the run never re-enables a host by itself.',
    fix: 'Keep it approved, or remove fronting to put every host back.',
  },
  account_switch_late: {
    label: 'Account fixed once in use',
    explain: 'The account can only change while nothing is in use for this node yet.',
    fix: 'Cancel the run and start again with the other account.',
  },
  test_link_no_match: {
    label: 'No entry for this transport',
    explain:
      'The test credential gets no single entry for this transport, so no test link can be built.',
    fix: 'Check that the node has exactly one enabled backend Host on this transport at its own address and port.',
  },
  test_link_render_failed: {
    label: 'Test link not rendered',
    explain: 'The candidate address could not be rendered into a connection for this transport.',
    fix: 'Check the transport SNIs and the address, then fetch the test link again.',
  },
  use_manual_setup: {
    label: 'Set up by hand',
    explain: 'Outline servers with no members have no test credential path.',
    fix: 'Give the node a first address on its page, or front it once it has members.',
  },
  choose_mode: {
    label: 'Choose a connection mode',
    explain: 'The node has no usable placement to mint the test credential on.',
    fix: 'Choose the connection mode whose placement covers this node.',
  },
  test_account_used_up: {
    label: 'Test account used up',
    explain:
      'The test account is used up and could not be reset, so no test link can be made with it. A test profile left connected in a client uses it up.',
    fix: 'Remove old test profiles from your clients, then try again.',
  },
  credential_unresolved: {
    label: 'Credential still settling',
    explain:
      'An earlier try to create the test credential may still land, so FCP waits before creating another.',
    fix: 'Try again in a couple of minutes.',
  },
  node_unknown: {
    label: 'Node not in inventory',
    explain: 'The backend inventory has no node with this identifier.',
    fix: 'Refresh the node list, then try again.',
  },
  node_address_unknown: {
    label: 'Node address unknown',
    explain: 'The backend reports no address for this node, so it cannot be checked from outside.',
    fix: 'Set the node address on the backend, then refresh the node list.',
  },
  keep_direct_enrolled: {
    label: 'Direct address not kept',
    explain:
      'This node is enrolled in Servers, so it goes live behind its new addresses only and members cannot stay on the direct one.',
    fix: 'Front it and hide the hosts the addresses cannot carry.',
  },
  not_edge_required: {
    label: 'Already direct',
    explain: 'Members of this node already receive its own address.',
  },
  simulator_disabled: {
    label: 'Test blocks are off',
    explain: 'This deployment does not accept test block evidence.',
    fix: 'Only a test deployment that sets EDGE_SIMULATOR_ALLOW accepts it.',
  },
  not_published: {
    label: 'Not in use',
    explain: 'Only an address members are given can be blocked for a test.',
  },
  simulation_active: {
    label: 'Test already running',
    explain: 'This address already has a test block running.',
    fix: 'End it first, or wait for it to expire.',
  },
  simulation_country: {
    label: 'Country not checked',
    explain: 'Addresses are not checked from that country, so a test block there would not count.',
    fix: 'Pick a country from the list, or turn its address checks on under Settings.',
  },
  simulation_origin_off: {
    label: 'Node not watched',
    explain: 'The detector does not look at a disabled node or one being deleted.',
    fix: 'Enable the node first.',
  },
  simulation_needs_probes: {
    label: 'Reachability checks are off',
    explain: 'A test block needs reachability checks on.',
    fix: 'Turn reachability checks on under Settings.',
  },
  simulation_limit: {
    label: 'Too many tests',
    explain: 'At most three test blocks run at once.',
    fix: 'End one first.',
  },
  simulation_ended: {
    label: 'Test ended',
    explain: 'The test block is no longer running.',
  },
  simulation_moved: {
    label: 'Address changed',
    explain: 'The test block no longer names an address in use.',
  },
  reprotect_not_bound: {
    label: 'Not live behind addresses yet',
    explain: 'Front again is for a node whose members already connect through its addresses.',
    fix: 'Use Front a node, or Go live if its addresses are ready.',
  },
  reprotect_not_enrolled: {
    label: 'Not an enrolled node',
    explain: 'Only a node the node role enrolled is fronted again from here.',
    fix: 'Use Replace on its addresses instead.',
  },
  reprotect_mixed_accounts: {
    label: 'More than one account',
    explain: 'This node is served through addresses from more than one provider account.',
    fix: "Replace its addresses one at a time from the node's page instead.",
  },
  reprotect_no_room: {
    label: 'No room for new addresses',
    explain: 'The node already uses as many addresses as one node may.',
    fix: "Remove an address on the node's page first, then front it again.",
  },
  // provider sets
  pick_switch_late: {
    label: 'Already in use',
    explain: 'That location already has an address in use in this run, so it cannot be swapped.',
    fix: "Let the run finish, then change the node's locations.",
  },
  set_uncovered_listener: {
    label: 'A transport has no location',
    explain: "None of the picked locations can carry one of this node's transports.",
    fix: 'Add a location whose provider carries it.',
  },
  set_too_large: {
    label: 'Too many addresses',
    explain: 'These locations would need more addresses than one node can have in use.',
    fix: 'Pick fewer locations.',
  },
  set_would_uncover: {
    label: 'Would leave members without',
    explain: 'Removing it would leave a transport without a tested address in another location.',
    fix: 'Put a tested address in use elsewhere first, then remove it.',
  },
  // provider locations (where an account creates its addresses)
  no_location: {
    label: 'No location yet',
    explain: 'The account has no location to create addresses in.',
    fix: 'Add a location on the provider page.',
  },
  location_capacity: {
    label: 'Location full',
    explain: 'The location already runs as many addresses as its limit allows.',
    fix: 'Raise the limit on the location or pick another one.',
  },
  location_not_offered: {
    label: 'Not offered to this account',
    explain: 'The provider does not offer that region or zone to these credentials.',
    fix: 'Pick one from the list the provider returned.',
  },
  location_unchecked: {
    label: 'Location not checked',
    explain: 'The provider could not be asked whether it offers that place to this account.',
    fix: 'Try again in a moment.',
  },
  location_options_needed: {
    label: 'Location options needed',
    explain:
      'A region was picked, but the account names no project or private network to use there.',
    fix: 'Open Change options and choose them.',
  },
  location_in_use: {
    label: 'Location still in use',
    explain: 'An address still lives in this location, or a node uses it.',
    fix: 'Remove or replace those addresses first.',
  },
  shared_certificate_in_use: {
    label: 'Certificate still in use',
    explain: 'Live fronts in this zone still use its shared certificate.',
    fix: 'Replace or remove those fronts first.',
  },
  shared_certificate_present: {
    label: 'Shared certificate still there',
    explain:
      'The account still has a shared certificate at the provider, which nothing could remove after the account is gone.',
    fix: 'Remove it with its zone under Locations on the account page, or delete it at the provider and test the account again.',
  },
  shared_certificate_not_ours: {
    label: 'Certificate not ordered by FCP',
    explain:
      'FCP found and reused this wildcard certificate, and removes only certificates its own fronts ordered.',
    fix: 'Remove it at the provider if nothing else uses it, then test the account again.',
  },
  template_value_required: {
    label: 'Region value needed',
    explain: 'The template leaves a value empty that this provider needs per region.',
    fix: 'Pick it for this location, or set it in the template.',
  },
  placement_on_location: {
    label: 'Region is set per location',
    explain: 'Where addresses are created is part of a location, not of the account.',
    fix: 'Add a location on the provider page instead.',
  },
  // a CDN location (a DNS zone) and what an import must match there
  location_unusable: {
    label: 'Zone cannot be used',
    explain: 'The provider reached that zone, but it cannot be used now.',
    fix: 'Fix the zone at the provider, then add the location again.',
    reasonFromServer: true,
  },
  dns_account_unusable: {
    label: 'DNS account cannot be used',
    explain: 'That DNS account cannot hold the records of this location.',
    fix: 'Pick a DNS account that can host DNS records and is switched on.',
    reasonFromServer: true,
  },
  hostname_not_in_zone: {
    label: 'Hostname outside the zone',
    explain: 'The hostname is not in the zone of the picked location.',
    fix: 'Pick the location whose zone holds the hostname.',
  },
  // "Doesn't work" / "Try another address" when no new address could be made now.
  replacement_cannot_start: {
    label: 'No new address now',
    explain: 'No new address can be created now, so this one was kept and nothing was removed.',
    fix: "Check the account's daily budget and limits and that new work is not paused, then try again.",
    reasonFromServer: true,
  },
} as const satisfies Record<string, CodeCopy>;

export const EDGE_REFUSAL_COPY: Record<string, CodeCopy> = REFUSAL_COPY;

export const EDGE_CODE_COPY: Record<string, CodeCopy> = { ...COPY, ...REFUSAL_COPY };

const ACRONYMS: Record<string, string> = {
  l4: 'L4',
  l7: 'L7',
  dns: 'DNS',
  tls: 'TLS',
  sni: 'SNI',
  udp: 'UDP',
  tcp: 'TCP',
  ddos: 'DDoS',
  bgp: 'BGP',
  cdn: 'CDN',
  id: 'ID',
  ip: 'IP',
  ipv4: 'IPv4',
  ipv6: 'IPv6',
  http: 'HTTP',
  https: 'HTTPS',
  ws: 'WebSocket',
  grpc: 'gRPC',
  vless: 'VLESS',
  reality: 'REALITY',
};

/**
 * The code words a humanised fallback swaps for the glossary word
 * (docs/servers.md, "Words"), so an unknown code never shows "edge" or "origin".
 */
const CODE_WORDS: Record<string, string> = {
  edge: 'address',
  edges: 'addresses',
  origin: 'node',
  origins: 'nodes',
  relay: 'node',
  relays: 'nodes',
  listener: 'transport',
  listeners: 'transports',
  inbound: 'transport',
  inbounds: 'transports',
  probe: 'reachability',
  probes: 'reachability',
  rotation: 'replacement',
  rotations: 'replacements',
  rotate: 'replace',
  rotated: 'replaced',
  burn: 'blocked',
  burned: 'blocked',
  quarantine: 'safety pause',
  quarantined: 'paused for safety',
  qualification: 'trust',
  qualify: 'trust',
  qualified: 'trusted',
  standby: 'spare',
  published: 'in use',
  unpublished: 'out of use',
  provision: 'create',
  provisioned: 'made',
  family: 'list',
  tag: 'name',
  panel: 'backend',
};

/** `snake_case`, `dotted.path` or `kebab-case` -> words, first word capitalised. */
export function humanizeCode(code: string): string {
  const words = code
    .split(/[._\-\s]+/)
    .filter(Boolean)
    .map((w) => {
      const lower = w.toLowerCase();
      return ACRONYMS[lower] ?? CODE_WORDS[lower] ?? lower;
    });
  if (words.length === 0) return '';
  const first = words[0]!;
  words[0] = ACRONYMS[first.toLowerCase()] ?? first[0]!.toUpperCase() + first.slice(1);
  return words.join(' ');
}

/** A provider's own numeric error code (`1000`, `9109`) or an HTTP status, never shown bare. */
const PROVIDER_NUMBER = /^\d{3,6}$/;

export function codeLabel(code: string | null | undefined): string {
  if (!code) return '';
  if (!EDGE_CODE_COPY[code] && PROVIDER_NUMBER.test(code)) return `Provider error ${code}`;
  return EDGE_CODE_COPY[code]?.label ?? humanizeCode(code);
}

export function codeExplain(code: string | null | undefined): string {
  if (!code) return '';
  if (!EDGE_CODE_COPY[code] && PROVIDER_NUMBER.test(code))
    return `The provider refused the call with its own error code ${code}.`;
  return EDGE_CODE_COPY[code]?.explain ?? `The server reported ${humanizeCode(code)}.`;
}

export function codeFix(code: string | null | undefined): string | undefined {
  if (!code) return undefined;
  return EDGE_CODE_COPY[code]?.fix;
}

// --- rotation phases ----------------------------------------------------------------------

export const ROTATION_PHASE_LABELS: Record<string, string> = {
  select: 'Selecting',
  provisioning: 'Creating an address',
  verifying: 'Verifying',
  publishing: 'Putting in use',
  host_flipping: 'Updating the backend',
  confirming: 'Confirming',
  finalizing: 'Finalizing',
  rolling_back: 'Rolling back',
  done: 'Done',
  failed: 'Failed',
  rolled_back: 'Rolled back',
  quarantined: 'Paused for safety',
  cancelled: 'Cancelled',
};

export const phaseLabel = (phase: string): string =>
  ROTATION_PHASE_LABELS[phase] ?? humanizeCode(phase);
export function phaseTone(phase: string): Tone {
  if (phase === 'done') return 'success';
  if (phase === 'failed' || phase === 'quarantined') return 'danger';
  if (phase === 'rolled_back' || phase === 'cancelled' || phase === 'rolling_back')
    return 'warning';
  return 'info';
}

// --- edge statuses / health / publication ----------------------------------------------------

export const EDGE_STATUS_LABELS: Record<string, string> = {
  planning: 'Planning',
  provisioning: 'Creating an address',
  verifying: 'Verifying',
  active: 'Active',
  draining: 'Retiring',
  destroying: 'Destroying',
  destroyed: 'Destroyed',
  failed: 'Failed',
  cancelled: 'Cancelled',
  quarantined: 'Paused for safety',
  needs_operator: 'Needs you',
};
export const edgeStatusLabel = (status: string): string =>
  EDGE_STATUS_LABELS[status] ?? humanizeCode(status);
export function edgeStatusTone(status: string): Tone {
  switch (status) {
    case 'active':
      return 'success';
    case 'planning':
    case 'provisioning':
    case 'verifying':
      return 'info';
    case 'draining':
    case 'destroying':
    case 'cancelled':
      return 'warning';
    case 'failed':
    case 'quarantined':
    case 'needs_operator':
      return 'danger';
    case 'destroyed':
      return 'muted';
    default:
      return 'neutral';
  }
}

/**
 * An edge's `health` is the PROVIDER's own check of the node behind it (a load
 * balancer's backend health check), never whether members can reach the
 * address: a new load balancer once answered every connection with a reset
 * while its backend check passed. The words say whose check it is;
 * reachability from outside has its own words (`outsideReachOf`).
 */
export const EDGE_HEALTH_LABELS: Record<string, string> = {
  online: 'Provider check passing',
  offline: 'Provider check failing',
  degraded: 'Provider check partly failing',
  unknown: 'No provider check',
};
export const healthLabel = (health: string): string =>
  EDGE_HEALTH_LABELS[health] ?? humanizeCode(health);
export function healthTone(health: string): Tone {
  switch (health) {
    case 'online':
      return 'success';
    case 'degraded':
      return 'warning';
    case 'offline':
      return 'danger';
    default:
      return 'muted';
  }
}

/** Whether an address answers from outside, from the probes (`outsideReachOf`). */
export type OutsideReach = 'reachable' | 'unreachable' | 'partly' | 'unchecked';

/**
 * An address's reachability from outside, from its probe summary
 * (`EdgeAdmin.reachability`, fresh evidence only, FCP's own vantage
 * included): every checked place reaches it, none does, some do, or nothing
 * checked it lately. A place with no verdict (`unknown`) is left out.
 */
export function outsideReachOf(
  reachability: { byCountry: ReadonlyArray<{ verdict: string }> } | null | undefined,
): OutsideReach {
  const verdicts = (reachability?.byCountry ?? [])
    .map((c) => c.verdict)
    .filter((v) => v !== 'unknown');
  if (verdicts.length === 0) return 'unchecked';
  if (verdicts.every((v) => v === 'reachable')) return 'reachable';
  if (verdicts.every((v) => v === 'unreachable')) return 'unreachable';
  return 'partly';
}
export const OUTSIDE_REACH_LABELS: Record<OutsideReach, string> = {
  reachable: 'Reachable from outside',
  unreachable: 'Unreachable from outside',
  partly: 'Reachable from some places',
  unchecked: 'Not checked from outside',
};
export function outsideReachTone(reach: string): Tone {
  switch (reach) {
    case 'reachable':
      return 'success';
    case 'unreachable':
      return 'danger';
    case 'partly':
      return 'warning';
    default:
      return 'muted';
  }
}

export const PUBLICATION_LABELS: Record<string, string> = {
  unpublished: 'Spare',
  published: 'In use',
  draining: 'Retiring',
};
export const publicationLabel = (p: string): string => PUBLICATION_LABELS[p] ?? humanizeCode(p);
export function publicationTone(p: string): Tone {
  if (p === 'published') return 'success';
  if (p === 'draining') return 'warning';
  return 'info';
}

export const READINESS_LABELS: Record<string, string> = {
  ready: 'Ready',
  pending: 'Pending',
  failed: 'Failed',
  unknown: 'Unknown',
};
export function readinessTone(r: string): Tone {
  if (r === 'ready') return 'success';
  if (r === 'pending') return 'info';
  if (r === 'failed') return 'danger';
  return 'muted';
}

export const HOST_STATE_LABELS: Record<string, string> = {
  absent: 'No Host',
  creating: 'Creating',
  present: 'Present',
  deleting: 'Deleting',
  unresolved: 'Unresolved',
  ambiguous: 'Ambiguous',
};
export function hostStateTone(s: string): Tone {
  if (s === 'present') return 'success';
  if (s === 'creating' || s === 'deleting') return 'info';
  if (s === 'unresolved' || s === 'ambiguous') return 'danger';
  return 'muted';
}

// --- guided setup ------------------------------------------------------------------------------

export const SETUP_STEP_TITLES: Record<SetupStepId, string> = {
  origin: 'Node',
  account: 'Provider account',
  template: 'Address template',
  relay: 'Node and transports',
  edge: 'First address',
  qualification: 'Trust',
  publish: 'In use',
  rendering: 'Rendering',
  automation: 'Automation',
};
export const SETUP_STEP_HINTS: Record<SetupStepId, string> = {
  origin: 'What the addresses dial: a node from a backend, a backend, or an address.',
  account: 'A cloud or CDN account with tested credentials.',
  template: 'The settings the account uses to create an address.',
  relay: 'The node and at least one deployed transport.',
  edge: 'One created or imported address.',
  qualification: 'Proof the account (and a CDN front) carries traffic end to end.',
  publish: 'At least one address in use.',
  rendering: 'Members receive rewritten subscriptions.',
  automation: 'Reachability checks and the detector watch the node.',
};
export const SETUP_STATUS_LABELS: Record<SetupStepStatus, string> = {
  done: 'Done',
  ready: 'Ready',
  blocked: 'Blocked',
  skipped: 'Not applicable',
};
export function setupStatusTone(s: SetupStepStatus): Tone {
  if (s === 'done') return 'success';
  if (s === 'ready') return 'info';
  if (s === 'blocked') return 'warning';
  return 'muted';
}

// --- attention -----------------------------------------------------------------------------

/** The button of each attention action: plain verbs in the glossary words (docs/servers.md, "Words"). */
export const ATTENTION_ACTION_LABELS: Record<AttentionAction, string> = {
  resolve_quarantine: 'Review the pause',
  resolve_operator: 'Look at the address',
  look_at_host: 'Look at the backend',
  open_setup: 'Resume fronting',
  open_relay: 'Open the node',
  open_edge: 'Open the address',
  open_account: 'Open the account',
  open_settings: 'Open settings',
  publish: 'Put it in use',
  provision: 'Create an address',
  qualify_front: 'Check the address',
  rotate: 'Replace the address',
  test_credentials: 'Test the account',
  verify_endpoint: 'Test the address',
  thaw: 'Resume new work',
  rebalance: 'Make room',
  require_edges: 'Go live',
  protect_node: 'Front the node',
  open_node: 'Review go-live',
  open_modes: 'Open Connection modes',
  open_probes: 'See the checks',
  open_run: 'Open the run',
  find_names: 'Find SNIs',
};

export function severityTone(s: AttentionSeverity): Tone {
  if (s === 'critical') return 'danger';
  if (s === 'warning') return 'warning';
  return 'info';
}

// --- guided setup runs (Autopilot) -------------------------------------------------------------

/** The four plain stages a guided run shows, in order. */
export const SETUP_RUN_PLAIN_STAGES = [
  'Creating the address',
  'Checking from outside',
  'Checking it works',
  'Going live',
] as const;

/**
 * The machine's ten stages folded onto the four plain ones (`done` = 5, past
 * the last). Defined next to SETUP_RUN_STAGES in the shared contract (the
 * server's origin status reads the same table) and re-exported here.
 */
export { SETUP_RUN_STAGE_STEP };

/** One card per interruption: `explain` is the sentence, `fix` the button (secondary in parentheses). */
export const SETUP_RUN_NEED_COPY: Record<SetupRunNeed, CodeCopy> = {
  account_untested: {
    label: 'Account not tested',
    explain: 'The provider account has not passed a credential test yet.',
    fix: 'Test again (Choose another account).',
  },
  account_incompatible: {
    label: 'Account cannot front this node',
    explain: 'The provider account cannot carry every transport this node serves.',
    fix: 'Choose another account.',
  },
  maintenance: {
    label: 'New work is paused',
    explain: 'New work is paused for maintenance, so the run cannot start any.',
    fix: 'Resume new work.',
  },
  too_many_inbounds: {
    label: 'Too many transports',
    explain: 'The node serves more transports than one run fronts.',
    fix: 'Pick the ones to front.',
  },
  use_manual_setup: {
    label: 'Set up by hand',
    explain: 'Outline servers with no members are outside the guided setup.',
    fix: 'Open its node and give it a first address there.',
  },
  choose_mode: {
    label: 'Connection mode needed',
    explain: 'The test account needs a connection mode with a placement on this backend.',
    fix: 'Choose connection mode.',
  },
  provider_failed: {
    label: 'Provider step failed',
    explain:
      'The provider could not create the address or put it in use. The detail names the step.',
    fix: 'Try again (Choose another account).',
  },
  internal_error: {
    label: 'FCP error',
    explain:
      'An error inside FCP stopped this step, not the provider. FCP tried it several times. The addresses made so far are kept.',
    fix: 'Try again.',
  },
  address_unreachable: {
    label: 'Address unreachable',
    explain:
      'The new address was unreachable from outside, even after FCP saved its configuration again where the provider allows.',
    fix: 'Check again (Try another address, Go live anyway).',
  },
  blocked_in: {
    label: 'Blocked in a country',
    explain:
      'The new address is blocked from a censored country on its first check but works from elsewhere.',
    fix: 'Try another address (Use it anyway, Check again).',
  },
  coverage_incomplete: {
    label: 'Not every transport covered',
    explain: 'The addresses in use had no room for one of the transports.',
    fix: 'Try again.',
  },
  try_it: {
    label: 'Try each address',
    explain:
      "Import each test link into a client, connect, load a page, then answer Works or Doesn't work.",
    fix: 'Works (Doesn’t work).',
  },
  test_account_used_up: {
    label: 'Test account used up',
    explain:
      'The test account is used up and could not be reset, so its test links will not connect. A test profile left connected in a client uses it up.',
    fix: 'Remove old test profiles from your clients, then try again.',
  },
  review_changed: {
    label: 'Hosts changed',
    explain: 'The backend now has unsupported Hosts the review did not show.',
    fix: 'Review the change.',
  },
  hide_failed: {
    label: 'Could not hide a Host',
    explain: 'The backend refused to hide one of the old direct Hosts.',
    fix: 'Check again (Hide them in the backend yourself).',
  },
  family_disabled: {
    label: 'Apps switched off',
    explain: 'Rendering is off for some apps, so members using them would get nothing.',
    fix: 'Turn on for those apps.',
  },
  rehearsal_failed: {
    label: 'Rehearsal failed',
    explain: 'A member body did not render through the new address. The detail names the case.',
    fix: 'Try again.',
  },
  resilience_short: {
    label: 'No backup elsewhere',
    explain:
      'A member would get a backup address from the same provider as the main one, though another provider is available.',
    fix: 'Try again. If it stays, check the render rules for those apps.',
  },
  node_not_approved: {
    label: 'Approve go-live',
    explain: 'Every address works. The node goes live for members once you approve it.',
    fix: 'Approve go-live.',
  },
  quarantined: {
    label: 'Paused for safety',
    explain: 'Replacing an address could not finish and paused this node.',
    fix: 'Check the backend, then keep the old or the new addresses.',
  },
};

export const SETUP_ACCOUNT_REASON_COPY: Record<SetupAccountReason, CodeCopy> = {
  account_untested: {
    label: 'Not tested',
    explain: 'The account has not passed a credential test.',
    fix: 'Test the credentials.',
  },
  account_disabled: { label: 'Disabled', explain: 'The account is disabled.' },
  layer_mismatch: {
    label: 'Cannot carry every transport',
    explain: 'The account makes a kind of address one of the transports cannot use.',
  },
  origin_unreachable: {
    label: 'Could not reach the node',
    explain:
      'The node did not answer the check of its WebSocket or HTTP transport, which is usually a passing network fault.',
    fix: 'Check again in a moment.',
  },
  origin_not_public: {
    label: 'Node address is not public',
    explain:
      "The node's address or hostname leads to no public address, so no CDN can reach its WebSocket or HTTP transport.",
    fix: 'Give the node a public address or point its hostname at one, then plan again.',
  },
  origin_private: {
    label: 'Node address is private',
    explain:
      'The backend lists a private address for this node, so a load balancer at a provider cannot reach it.',
    fix: "Give the node's public IP address on the first step.",
  },
  origin_name: {
    label: 'Node address is a hostname',
    explain:
      'The backend lists a hostname for this node, and a load balancer forwards only to an IP address.',
    fix: "Give the node's public IP address on the first step.",
  },
  test_link_unavailable: {
    label: 'New address cannot be tested',
    explain:
      "No Host dials the node at its own address, and FCP cannot build this transport's entry from the node, so a new address here cannot be tested.",
    fix: "Add a Host at the node's own address for this transport, or pick a CDN location.",
  },
  origin_port_not_carried: {
    label: 'Wrong port for gRPC',
    explain: 'A CDN passes gRPC only to a node listening on port 443.',
    fix: 'Move the gRPC transport to port 443.',
  },
  host_header_rejected: {
    label: 'Node takes only its hostname',
    explain:
      "The node answers only to its own hostname as the Host, and this CDN's fronts send theirs instead.",
    fix: "Pick a CDN that sends the node's hostname, or let the node answer any Host.",
  },
  account_capacity_reached: {
    label: 'No room',
    explain: 'The account has fewer free addresses than this node needs.',
    fix: 'Raise its address limit or free an address.',
  },
  account_budget_exhausted: {
    label: 'Daily budget used',
    explain: 'The account has fewer allocations left today than this node needs.',
    fix: 'Wait for tomorrow or raise the budget.',
  },
  account_spend_cap_reached: {
    label: 'Spend cap reached',
    explain: 'These addresses would take the account past the monthly spend cap set on it.',
    fix: 'Raise the cap on the account, or pick another location.',
  },
  off_network: {
    label: 'Not on the transport’s network',
    explain:
      "This account's transports here have SNIs on one network, and this place is not on it or its network is unknown.",
    fix: 'Pick a location on that network, or set this location’s network on its provider account.',
  },
  location_only_for_some_countries: {
    label: 'Only for some countries',
    explain:
      'This location is only for some countries. A new node’s first address must be for everyone, so an address made here would stay a spare.',
    fix: 'Pick a location for everyone. Add this one to the node’s locations once it is set up.',
  },
  provider_mismatch: {
    label: 'Other provider pinned',
    explain: 'A transport on this node is pinned to another provider.',
  },
  dns_zone_missing: {
    label: 'No DNS zone',
    explain: 'This location names no DNS zone.',
    fix: 'Add a location in one of the zones the account reaches.',
  },
  no_location: {
    label: 'No location yet',
    explain: 'The account has no location to create addresses in.',
    fix: 'Add a location to the account.',
  },
  location_disabled: {
    label: 'Location switched off',
    explain: 'This location is switched off on the account.',
    fix: 'Switch it on from the provider page.',
  },
  location_capacity_reached: {
    label: 'Location full',
    explain: 'This location has fewer free addresses than this node needs.',
    fix: 'Raise its limit or free an address there.',
  },
  caa_forbids_ca: {
    label: 'CAA forbids its CA',
    explain: 'The zone’s CAA records do not let this account’s certificate authority issue.',
    fix: 'Allow it in the CAA records and check the zone again, or choose another authority for this node.',
  },
  shared_certificate_failed: {
    label: 'Shared certificate failed',
    explain: 'The wildcard certificate this account’s fronts share in this zone failed to issue.',
    fix: 'Open the account to see why, then retry the certificate.',
  },
  shared_certificate_ambiguous: {
    label: 'Wildcard not reusable',
    explain: 'The zone’s wildcard is covered by a certificate this account would not order.',
    fix: 'Open the account to see it, or switch it to one certificate per front.',
  },
  location_check_failed: {
    label: 'Zone check refused',
    explain: "This zone's last check refused it.",
    fix: 'Check it again from the provider page.',
  },
  dns_account_missing: {
    label: 'DNS account gone',
    explain: 'The DNS account this front writes its records through no longer exists.',
    fix: 'Add a location that names another DNS account.',
  },
  dns_account_disabled: {
    label: 'DNS account switched off',
    explain: 'The DNS account this front writes its records through is switched off.',
    fix: 'Switch it on from its provider page.',
  },
  hostname_pool_empty: {
    label: 'No hostname left',
    explain: 'Every hostname listed on this account was taken by a front before.',
    fix: "Add a hostname to the site at the provider, then add it to the account's hostname list.",
  },
  zone_mode_unknown: {
    label: 'Zone mode not read',
    explain: "The zone's encryption mode was never read.",
    fix: 'Check the zone again from the provider page.',
  },
  project_unresolved: {
    label: 'No project',
    explain:
      "This location names no Project id and the API key's default project could not be read.",
    fix: 'Set the Project id on this location.',
  },
  size_not_multicloud: {
    label: 'Size takes Scaleway servers only',
    explain: 'This size only accepts servers hosted at Scaleway.',
    fix: "Set this location's size to a multi-cloud one, such as LB-GP-L or LB-GP-XL.",
  },
  l4_not_for_websocket: {
    label: 'Not for a WebSocket node',
    explain:
      "A load balancer cannot front a WebSocket node, because members would send the node's own hostname.",
    fix: 'Use a CDN account.',
  },
};

export function setupRunNeedCopy(code: string | null | undefined): CodeCopy {
  const known = code ? (SETUP_RUN_NEED_COPY as Record<string, CodeCopy>)[code] : undefined;
  return (
    known ?? {
      label: humanizeCode(code ?? ''),
      explain: `The run stopped: ${humanizeCode(code ?? 'unknown')}. Open it to see what to do.`,
    }
  );
}

// --- audit actions (Timeline) ----------------------------------------------------------------

const AUDIT_ACTION_LABELS: Record<string, string> = {
  'relay.create': 'Node added',
  'relay.registered': 'Node registered',
  'relay.upsert': 'Node registered',
  'relay.update': 'Settings changed',
  'relay.delete': 'Fronting removed',
  'relay.delivery.released': 'Delivery binding released',
  'edge.restore.direct_skipped': 'Removal finished without restoring direct',
  'relay.listener.upsert': 'Transport registered',
  'relay.listener.update': 'Transport changed',
  'relay.listener.retire': 'Transport retired',
  'relay.listener.name.retire': 'SNI retired',
  'relay.listener.name.reactivate': 'SNI reactivated',
  'relay.listener.sni_pick': 'SNI selection changed',
  'edge.sni.names.accepted': 'New SNIs given to members',
  'edge.sni.names.tested': "FCP's client check tested new SNIs",
  'edge.sni.names.test_again': "FCP's client check asked to test again",
  'edge.sni.names.auto_retry': "FCP's client check started testing again by itself",
  'relay.edge_pick': 'Members spread over the addresses',
  'relay.lanes': 'Trusted addresses changed',
  'edge.lane_retired': 'Old open address taken out of use',
  'edge.drain_hold.started': 'Old address kept up for apps that have not refreshed',
  'edge.drain_hold.released': 'Old address no longer kept up',
  'relay.host.created': 'Backend updated with the new address',
  'relay.host.deleted': 'Old address removed from the backend',
  'relay.host.adopted': 'Backend Host adopted',
  'relay.host.adopt_requested': 'Host adoption requested',
  'relay.host.released': 'Backend Host released',
  'relay.qualification_credential': 'Trust credential changed',
  'relay.qualification_reset': 'Test account reset',
  'edge.published': 'Address in use',
  'edge.unpublished': 'Address taken out of use',
  'edge.publish_held': 'Address kept as a spare',
  'edge.rotated': 'Address replaced',
  'edge.burned': 'Address replaced (blocked)',
  'edge.rolled_back': 'Replacement rolled back',
  'edge.rotation_failed': 'Replacement failed',
  'edge.quarantined': 'Paused for safety',
  'edge.quarantine_resolved': 'Safety pause lifted',
  'edge.destroy': 'Address destroy requested',
  'edge.destroyed': 'Address destroyed',
  'edge.destroy_failed': 'Address destroy failed',
  'edge.retry_destroy': 'Destroy retried',
  'edge.delete': 'Address deleted',
  'edge.forget': 'Address forgotten',
  'edge.reactivate': 'Address reactivated',
  'edge.adopted': 'Address imported',
  'edge.drift': 'Drift observed',
  'edge.orphan_suspected': 'Orphaned resource suspected',
  'edge.live.pulled': 'Live snapshot refreshed',
  'edge.block_suspected': 'Address looks blocked',
  'edge.block_cleared': 'Address no longer looks blocked',
  'edge.block_simulation.started': 'Test block started',
  'edge.block_simulation.ended': 'Test block ended',
  'edge.delivery.binding_released': 'Delivery binding released',
  'edge.provider.test': 'Credentials tested',
  'edge.provider.qualify': 'Account trust changed',
  'edge.provider_account.create': 'Provider account created',
  'edge.provider_account.update': 'Provider account changed',
  'edge.provider_account.delete': 'Provider account deleted',
  'edge.provider_account.qualified': 'Account trust changed',
  'edge.provider_account.credentials_rotated': 'Account credentials replaced',
  'edge.provider_account.cost_changed': 'Account cost settings changed',
  'edge.template.create': 'Template created',
  'edge.template.update': 'Template changed',
  'edge.template.delete': 'Template deleted',
  'admin.edge.provision': 'Address requested',
  'admin.edge.test_provision': 'Test address requested',
  'admin.edge.ddos.change': 'DDoS protection changed',
  'edge.agent_token_made': 'Node agent token made',
  'admin.edge.agent_command_revealed': 'Node agent command shown',
  'admin.edge.publish': 'Put in use requested',
  'admin.edge.rotate': 'Replacement requested',
  'admin.edge.burn': 'Replacement requested (blocked)',
  'admin.edge.cancel': 'Cancel requested',
  'admin.edge.config.change': 'Address settings changed',
  'admin.edge.render.change': 'Rendering settings changed',
  'admin.edge.probe.change': 'Reachability settings changed',
  'admin.edge.maintenance': 'Maintenance switch changed',
  'admin.edge.reset': 'Address tables reset',
  'admin.edge.limits_raised': 'Account limits raised to the new defaults',
  'edge.pool_expanded': 'Pool expanded for an uncovered transport',
  'edge.relay.rebalanced': 'Duplicate address sent back to spare',
  'edge.automation.set': 'Automatic replacement switched',
  'edge.setup_run.started': 'Fronting started',
  'edge.setup_run.needs_operator': 'Fronting waiting for you',
  'edge.setup_run.go_live': 'Fronting live',
  'edge.setup_run.finished': 'Fronting finished',
  'edge.setup_run.cancelled': 'Fronting cancelled',
  'edge.render.enabled_by_setup': 'Rendering turned on by a guided setup',
  'probe.requested': 'Reachability check requested',
  'probe.run': 'Reachability check finished',
  'probe.verdict': 'Reachability changed',
  'edge.country.state': 'Result from a country changed',
  'edge.country.mark': 'Marked for a country',
  'edge.country.check': 'Checked from every country',
  'probe.target.create': 'Reachability target created',
  'probe.target.update': 'Reachability target changed',
  'probe.target.delete': 'Reachability target deleted',
  // Every other action the server audits (convex/lib/audit.ts; the test keeps them in step).
  'edge.provider_account.options_changed': 'Account options changed',
  'edge.provider_account.options_migrated': 'Account options moved to the new format',
  'edge.provider_account.fronting_changed': 'Account fronting changed',
  'edge.provider_account.fronting_migrated': 'Account fronting moved to the new format',
  'edge.provider_account.upsert': 'Provider account saved',
  'edge.provider_account.auto_qualified': 'Account trusted automatically',
  'edge.provider_account.shared_certificate_removed': 'Shared certificate removed from the account',
  'edge.location.created': 'Location added',
  'edge.location.updated': 'Location changed',
  'edge.location.network': 'Location network set',
  'edge.location.countries': 'Location countries changed',
  'edge.location.only': 'Location set for its countries only',
  'edge.location.member_place': 'Place members see for a location changed',
  'edge.location.removed': 'Location removed',
  'edge.locations.migrated': 'Locations moved to the new format',
  'edge.locations.l7_migrated': 'CDN locations moved to the new format',
  'edge.audience_rollback': "Countries' own addresses rolled back",
  'edge.audience_retired': "A country's own addresses retired",
  'edge.network.create': 'Network added',
  'edge.network.update': 'Network changed',
  'edge.network.delete': 'Network deleted',
  'edge.network.hunt': 'Finding SNIs on a network switched',
  'edge.verified': 'Address tested with a real session',
  'edge.client_check': "Address checked with FCP's client",
  'edge.verification.rung': 'Address check step reached',
  'edge.auto_replace_held': 'Automatic replacement held',
  'edge.auto_replace_resumed': 'Automatic replacement resumed',
  'edge.fresh_name_blocked': 'New hostname blocked before use',
  'edge.transport_blocked': 'Connection type looks blocked',
  'edge.cdn_refused': 'CDN refused in a country',
  'edge.fleet_brake': 'Fleet brake switched',
  'edge.profile.create': 'Profile added',
  'edge.profile.update': 'Profile changed',
  'edge.profile.delete': 'Profile deleted',
  'edge.profile.qualified': 'Profile checked',
  'edge.profile.sni.retire': "Profile's SNIs retired",
  'edge.profile.sni.reactivate': "Profile's SNIs back in use",
  'edge.test_credential': 'Test credentials changed',
  'edge.host.hidden': 'Direct address hidden in the backend',
  'edge.host.restored': 'Direct address restored in the backend',
  'edge.host.reappeared': 'Direct address back in the backend',
  'edge.render.withheld': 'Unplaced entry left out for members',
  'edge.name.live': 'Address hostname in use',
  'edge.name.moved': 'Address hostname moved',
  'edge.name.removed': 'Address hostname removed',
  'edge.name.parked': 'Address hostname parked',
  'admin.edge.name.renew': 'Address hostname renewal requested',
  'admin.edge.name.dismiss': 'Address hostname notice dismissed',
  'edge.relay.restore_started': 'Removing fronting',
  'edge.relay.restore_finished': 'Direct address steps finished',
  'edge.relay.providers_changed': 'Node locations changed',
  'edge.relay.pick_want': 'Addresses wanted in a location changed',
  'edge.relay.pick_audience': 'Location kept for some countries',
  'edge.relay.pick_audience_only': 'Location kept for its countries only',
  'edge.relay.own_pool': "A country's own addresses switched",
  'edge.relay.own_budget': "Countries' own replacement budget changed",
  'edge.relay.country_defaults': 'Country defaults written on the node',
  'edge.relay.country_defaults_opt_out': 'Node opted out of a country default',
  'edge.country_default': 'Country defaults changed',
  'edge.freedom.edges_only': 'Freedom only through fronting switched',
  'edge.sni.config.update': 'SNI settings changed',
  'edge.sni.family.create': 'SNI list added',
  'edge.sni.family.update': 'SNI list changed',
  'edge.sni.family.delete': 'SNI list deleted',
  'edge.sni.names.import': 'SNIs imported',
  'edge.sni.names.retire': 'SNIs retired',
  'edge.sni.names.auto_retire': 'SNI retired automatically after a long suspension',
  'edge.sni.names.reactivate': 'SNIs back in use',
  'edge.sni.names.burn': 'SNIs marked blocked',
  'edge.sni.names.recheck': 'SNIs checked again',
  'edge.sni.names.use_anyway': 'SNIs allowed off-network switched',
  'edge.sni.names.move': 'SNIs moved to another list',
  'edge.sni.names.country': 'SNIs marked for a country',
  'edge.sni.names.displaced': 'SNIs drained to make room',
  'edge.sni.inbound.bind': 'SNI list tied to a transport',
  'edge.sni.inbound.unbind': 'SNI list untied from a transport',
  'edge.sni.router.convert': 'Router for SNIs turned on for a port',
  'edge.sni.router.carryover': 'Router for SNIs: held SNIs kept while checked',
  'edge.sni.router.active': 'Router for SNIs checked on every node',
  'edge.sni.router.failed': 'Router for SNIs not written',
  'edge.sni.router.revert': 'Router for SNIs turning off',
  'edge.sni.router.off': 'Router for SNIs turned off',
  'edge.sni.router.name_retired': 'SNI taken off one node by the router checks',
  'edge.sni.router.name_reoffered': 'SNI offered on one node again by the router checks',
  'edge.sni.router.fallback_failed':
    'Router for SNIs: SNIs off the list stopped reaching the default site',
  'edge.sni.reprove': 'SNIs sent for a fresh test without a write',
  'edge.sni.transport.manage': "Transport's SNIs managed by FCP",
  'edge.sni.hunt.cert': 'SNIs found in a certificate',
  'edge.sni.hunt.import': 'Found SNIs added',
  'edge.sni.hunt.ignore': 'Found SNIs ignored',
  'edge.sni.hunt.unignore': 'Found SNIs no longer ignored',
  'edge.sni.hunt.recheck': 'Found SNIs checked again',
  'edge.sni.hunt.measure': 'Found SNIs measured',
  'edge.sni.hunt.sweep': 'Network sweep for SNIs',
  'edge.sni.hunt.ct': 'Certificate logs searched for SNIs',
  'edge.sni.hunt.list_feed': 'SNIs found in a country list',
  'edge.sni.vantage.batch': 'SNIs checked from inside a country',
  'edge.sni.vantage.request': 'Check from inside a country requested',
  'edge.sni.vantage.apply': 'Results from inside a country applied',
  'edge.sni.vantage.auto_apply': 'Results from inside a country applied by FCP',
  'admin.edge.list.create': 'Country list added',
  'admin.edge.list.update': 'Country list changed',
  'admin.edge.list.delete': 'Country list deleted',
  'admin.edge.list.upload': 'Country list uploaded',
  'admin.edge.list.fetch': 'Country list fetched',
  'admin.edge.list.approve': 'Country list version approved',
  'admin.edge.list.reject': 'Country list version rejected',
  'admin.edge.list.feeds': 'Country list sources changed',
  'admin.edge.list.refeed': 'Country list sources read again',
  'admin.edge.list.mark_seen': 'Country list change marked seen',
  'edge.list.published': 'Country list version in use',
  'edge.list.held': 'Country list version held',
  'edge.list.failed': 'Country list update failed',
  'edge.list.prefer.applied': 'SNIs preferred from country lists changed',
  'relay.slot.upsert': 'Node slot saved',
  'relay.slot.retire': 'Node slot retired',
  'relay.host.lost': 'Address missing from the backend',
};

/**
 * A failed run named by what it was: adding a spare or a new address is no
 * replacement, and putting a spare in use is neither (`kind` / `spare` of the
 * `edge.rotation_failed` payload or the `rotation_failed` attention facts).
 * Null for a replace, or when the kind is not known: the action's own label stands.
 */
export function failedRunLabel(facts: unknown): { label: string; explain: string } | null {
  if (!facts || typeof facts !== 'object') return null;
  const f = facts as Record<string, unknown>;
  if (f['kind'] === 'provision')
    return f['spare'] === false
      ? {
          label: 'Adding an address failed',
          explain: 'A new address for this node could not be created.',
        }
      : {
          label: 'Adding a spare failed',
          explain: 'A new spare address for this node could not be created.',
        };
  if (f['kind'] === 'publish')
    return {
      label: 'Putting an address in use failed',
      explain: 'A spare address of this node could not be put in use.',
    };
  return null;
}

/** The provider's own words behind a failure (redacted by the server), as a sentence; null when it said none. */
export function providerAnswerWords(facts: unknown): string | null {
  if (!facts || typeof facts !== 'object') return null;
  const a = (facts as Record<string, unknown>)['answer'];
  if (typeof a !== 'string' || a.trim() === '') return null;
  const t = a.trim();
  return `The provider answered: ${t}${/[.!?]$/.test(t) ? '' : '.'}`;
}

/** An action with its own words (the rest are spelled out from the code; a test keeps this rare). */
export function hasAuditActionWords(action: string): boolean {
  return Object.hasOwn(AUDIT_ACTION_LABELS, action);
}

export function auditActionLabel(action: string, payload?: unknown): string {
  if (action === 'edge.rotation_failed') {
    const run = failedRunLabel(payload);
    if (run) return run.label;
  }
  const known = AUDIT_ACTION_LABELS[action];
  if (known) return known;
  // 'edge.foo_bar' -> 'Address foo bar'; 'admin.edge.x' -> 'Address x'.
  const stripped = action.replace(/^admin\./, '');
  return humanizeCode(stripped);
}

/** The restore workflow (removing fronting) phase, as the node page shows it. */
export const RESTORE_PHASE_WORDS: Record<string, string> = {
  freeze: 'Pausing changes on this node',
  settle: 'Waiting for the backend to settle',
  verify_fcp_raw: 'Checking what the backend serves',
  release_binding: 'Handing members the direct address',
  restore: 'Restoring the direct address in the backend',
  verify_direct: 'Checking the direct address works',
  finish: 'Finishing',
};
export const restorePhaseWords = (phase: string): string =>
  RESTORE_PHASE_WORDS[phase] ?? humanizeCode(phase);

/**
 * "Skip restoring direct" (`POST relays/{id}/restore/skip-direct`): a node
 * removal held at the direct check. Offered only there, once the check has
 * held (an attempt counted), and never for a restore that keeps the node.
 */
export function skipDirectOffered(
  restore: { purpose: string; phase: string; attempt: number } | null | undefined,
): boolean {
  return (
    !!restore &&
    restore.purpose === 'delete_relay' &&
    restore.phase === 'verify_direct' &&
    restore.attempt > 0
  );
}

/** The note under the step, the button and its confirm. */
export const SKIP_DIRECT = {
  button: 'Skip restoring direct',
  title: 'Skip restoring direct?',
  body: "The removal finishes without the node's direct address. Members on this node then keep no direct entry, so their apps cannot reach it until the backend gives them one again. Its provider addresses are retired as usual.",
  confirm: 'Skip and finish removal',
  done: 'Direct check skipped. The removal finishes now.',
} as const;

/** Why the direct check holds, from the restore's last error (`<code>:<group>`). */
export function skipDirectHeldWords(lastError: string | null | undefined): string {
  const code = (lastError ?? '').split(':')[0] ?? '';
  const goneForGood =
    "It is checked again every few minutes. If the node's direct address is gone for good, skip restoring direct.";
  if (code === 'no_direct_entry')
    return 'Held: the backend gives members of this node no direct address, so this check cannot pass. Put one back in the backend and the removal finishes by itself, or skip restoring direct.';
  if (code === 'fetch_failed' || code === 'unreadable_body')
    return `Held: a member's subscription could not be read from the backend. ${goneForGood}`;
  return `Held: ${code ? humanizeCode(code) : 'the check did not pass'}. ${goneForGood}`;
}
