/**
 * Scheduled jobs (P8): replaces jobs/dispatcher.ts + the per-platform cron
 * triad (Workers triggers / node-cron / external scheduler). Convex runs these
 * natively; each target is an internalAction/internalMutation already built and
 * live-tested in P5/P6. Bulk sweeps take a bounded page per run (the functions
 * cap at 100 to 500 rows) and simply catch up on the next tick.
 *
 * Tier propagation is NOT a cron: it's event-driven. lifecycle.setMembership
 * schedules pushTierToBackend via ctx.scheduler.runAfter on each tier change.
 */
import { cronJobs } from 'convex/server';
import { internal } from './_generated/api';

const crons = cronJobs();

// active→grace→disabled for lapsed memberships (per-tier grace window).
crons.interval('grace-sweep', { minutes: 10 }, internal.lifecycle.runGraceSweep, {});

// Hard-delete subscriptions whose 24h regenerate/switch-backend grace elapsed.
crons.interval('tombstone-sweep', { minutes: 10 }, internal.lifecycle.sweepTombstones, {});

// Resume member-requested account deletions whose next attempt is due (a
// failed backend delete's backoff, a drain, or a run that died holding its
// lease). Each deletion also schedules its own retry; this is the backstop.
crons.interval('account-deletions', { minutes: 10 }, internal.accountDeletion.resumeDue, {});

// Ping active backend instances of every type; stamp lastHealthOkAt + rtt
// (feeds pool selection). Per-type health lives in the provider registry.
crons.interval('backend-healthcheck', { minutes: 10 }, internal.backendServers.healthcheck, {});

// Reconcile the free-fleet donation bandwidth bonus: re-cap every free key to
// base+bonus when the shared monthly pool changed, and reset to base when the
// calendar month rolls over. Idempotent + cheap when nothing changed (the
// donation grant also schedules this immediately; the cron is the backstop).
crons.interval('donation-bonus-reconcile', { hours: 1 }, internal.donations.applyFreeBonus, {});

// Node logging privacy (docs/privacy.md §5): check every Remnawave config profile
// and turn logging off on any found logging (the Apply button's safe
// read-modify-write). Steady state writes nothing and restarts no node; a backend
// a server change holds is only read and left for the next run. Each run is
// stored as the card's "last check" (appState `logging:lastCheck`).
crons.interval('logging-privacy', { hours: 1 }, internal.backendServers.autoHardenLogging, {});

// Egress routes (docs/servers.md "Egress routes"): keep each active backend's
// profile carrying FCP's WARP routes and strip them wherever they are no longer
// wanted, through the backend-write ledger. Dormant (no target) by default.
crons.interval('egress-routes', { hours: 1 }, internal.egress.cronRun, {});

// The node-local DNS resolver (docs/servers.md "The node-local DNS resolver"):
// keep each active backend's profile sending DNS to its nodes' own resolver,
// strip it wherever no longer wanted, through the ledger. Dormant by default.
crons.interval('node-resolver', { hours: 1 }, internal.nodeResolver.cronRun, {});

// The revocation watch (docs/backends.md "Revoking a key with an open Hysteria
// connection"): read revoked Hysteria keys' bytes; restart a node whose revoked
// key keeps moving them. A no-op unless revocation.watch is on.
crons.interval('revocation-watch', { minutes: 5 }, internal.revocationWatches.sweep, {});

// Deactivate + RETAIN idle free users (reclaim the key, keep the row on the free
// tier, reactivatable on return); never deletes — manual purgeInactiveFree removes.
crons.daily(
  'deactivate-idle-free',
  { hourUTC: 3, minuteUTC: 0 },
  internal.lifecycle.deactivateIdleFree,
  {},
);

// Drop expired session + rate-limit rows (the tables that replaced KV TTLs).
// HOURLY, not daily: each run drains at most 500 x 51 rows, and these tables
// gain rows with request traffic (a once-a-day run caps them at ~25.5k/day).
crons.hourly('session-sweep', { minuteUTC: 15 }, internal.sessions.sweepExpired, {});
crons.hourly('rate-limit-sweep', { minuteUTC: 30 }, internal.rateLimits.sweepExpired, {});

// Drop the config routes' outcome buckets past two hours (configFetchHealth.ts):
// the status page reads at most the last hour.
crons.hourly('config-fetch-sweep', { minuteUTC: 35 }, internal.configFetchHealth.sweep, {});

// Drop consumed PoP request nonces past their freshness window (Phase 2). One
// row per PoP-signed request: one open /account tab alone writes ~4k a day.
crons.hourly('replay-guard-sweep', { minuteUTC: 45 }, internal.replayGuard.sweepExpired, {});

// Drop expired admin invite rows (multi-admin onboarding tokens).
crons.daily(
  'admin-invite-sweep',
  { hourUTC: 3, minuteUTC: 55 },
  internal.admins.sweepExpiredInvites,
  {},
);

// Drop node installer enrollment codes 7 days after they expired (nodeEnroll.ts).
crons.daily('node-enroll-sweep', { hourUTC: 4, minuteUTC: 5 }, internal.nodeEnroll.sweep, {});

// Keep a live manifest-signed HPKE epoch key (CDN-blinding Phase 3); the login
// request seals to the current epoch key, not the multi-day static key. Every
// minute the Node check (lib/hpkeCrypto.ts maintainEpoch) confirms the volatile
// seed store still holds the current seed, and re-mints when it does not or when
// the epoch is 10 min old; minting also destroys long-expired epoch seeds
// (forward secrecy). Gated in the isolate (keyEpochs.maybeRotate) so a dark
// deployment never starts that Node action. A daily backstop sweep runs even if
// rotation stalls.
crons.interval('epoch-key-rotate', { minutes: 1 }, internal.keyEpochs.maybeRotate, {});
// Restore the full traffic limit of keys whose quota-carry period ended
// (lib/quotaCarry.ts). Hourly, so the month roll lands within the hour.
crons.interval('quota-carry-expire', { hours: 1 }, internal.lifecycle.expireQuotaCarries, {});
crons.daily('epoch-key-sweep', { hourUTC: 3, minuteUTC: 50 }, internal.keyEpochs.sweepExpired, {});

// Member issue telemetry: bounded daily delete of rows past the admin-tunable
// diagnostics.retentionDays window (default 90).
crons.daily(
  'issue-telemetry-retention',
  { hourUTC: 3, minuteUTC: 40 },
  internal.issueReports.sweep,
  {},
);

// P2: retention sweeps for the append-only tables (bounded daily deletes past a
// per-table window) so storage doesn't grow without bound.
crons.daily('retention-audit', { hourUTC: 4, minuteUTC: 0 }, internal.retention.sweepAuditLog, {});
crons.daily(
  'retention-webhooks',
  { hourUTC: 4, minuteUTC: 5 },
  internal.retention.sweepWebhookEvents,
  {},
);
crons.daily(
  'retention-telegram-updates',
  { hourUTC: 4, minuteUTC: 7 },
  internal.telegramBot.sweepUpdates,
  {},
);
crons.daily(
  'retention-tier-history',
  { hourUTC: 4, minuteUTC: 10 },
  internal.retention.sweepTierHistory,
  {},
);
crons.daily(
  'retention-subscriptions',
  { hourUTC: 4, minuteUTC: 20 },
  internal.retention.sweepDeletedSubscriptions,
  {},
);
crons.daily(
  'retention-billing-orders',
  { hourUTC: 4, minuteUTC: 25 },
  internal.retention.sweepBillingOrders,
  {},
);
crons.daily(
  'retention-referrals',
  { hourUTC: 4, minuteUTC: 26 },
  internal.retention.sweepReferrals,
  {},
);
crons.daily(
  'retention-redemption-codes',
  { hourUTC: 4, minuteUTC: 27 },
  internal.retention.sweepRedemptionCodes,
  {},
);
crons.daily(
  'retention-webauthn-auth',
  { hourUTC: 4, minuteUTC: 30 },
  internal.retention.sweepWebauthnAuthChallenges,
  {},
);
crons.daily(
  'retention-webauthn-reg',
  { hourUTC: 4, minuteUTC: 35 },
  internal.retention.sweepWebauthnRegistrationChallenges,
  {},
);
// Member passkey challenge tables (mirror the admin sweeps above).
crons.daily(
  'retention-member-webauthn-auth',
  { hourUTC: 4, minuteUTC: 40 },
  internal.memberPasskeys.sweepExpiredAuthChallenges,
  {},
);
crons.daily(
  'retention-member-webauthn-reg',
  { hourUTC: 4, minuteUTC: 45 },
  internal.memberPasskeys.sweepExpiredRegistrationChallenges,
  {},
);

// Expire abandoned membership checkouts (pending/confirming with no terminal
// webhook past the TTL). Frequent: abandoned checkouts are common, and an
// expired order should stop the SPA's poll promptly. Never grants.
crons.interval(
  'billing-pending-sweep',
  { minutes: 15 },
  internal.retention.expireStalePendingOrders,
  {},
);

// Backstop: clear the transient plaintext gift-code reveal from paid gift orders
// the buyer never acknowledged (an explicit ack clears it sooner), so plaintext
// gift codes never linger at rest. The codes stay hash-only in redemptionCodes.
crons.interval(
  'billing-gift-reveal-sweep',
  { hours: 1 },
  internal.retention.clearStaleGiftReveals,
  {},
);

// Direct crypto checkout with coin source "account": re-read the coins switched
// on in the NOWPayments dashboard. No-op unless that mode is on.
crons.interval('billing-nowpayments-coins', { hours: 1 }, internal.billing.refreshAccountCoins, {});

// Keep the S3 subscription mirrors fresh: a full pass over every mirrored key
// re-renders it and rewrites each copy whose object does not hold that body
// (the sync ledger, convex/mirrorCopies.ts). No-op unless a mirror provider
// exists. The censorship-fallback URL is only useful if it isn't stale.
crons.interval('mirror-refresh', { hours: 6 }, internal.storage.refreshActiveMirrors, {});
// The mirror barrier: an upload whose delivery policy moved while it was in
// flight is re-rendered under the current one, or the object withdrawn.
// The gates (cronGates.ts) run in V8 and start the Node action only when due.
crons.interval('mirror-barrier-repair', { minutes: 5 }, internal.cronGates.mirrorBarrierRepair, {});
// Read mirror copies back through the URL each member holds and compare them
// with what FCP wrote (a copy every ~6 h; one that found a problem sooner).
crons.interval('mirror-verify', { minutes: 15 }, internal.cronGates.mirrorVerify, {});

// Self-heal the maintained user-status counter (statusCounters.ts) that feeds the
// /status health-gate — recomputes it exactly, correcting any missed transition bump.
crons.daily(
  'user-counts-reconcile',
  { hourUTC: 4, minuteUTC: 0 },
  internal.userStats.reconcileUserCounts,
  {},
);
// Same self-heal for the session counter behind statusSummary's PoP tally
// (bumped live on every session insert/delete; this corrects any missed bump).
crons.daily(
  'session-counts-reconcile',
  { hourUTC: 4, minuteUTC: 10 },
  internal.userStats.reconcileSessionCounts,
  {},
);
// And for the mirror sync ledger: drop rows a subscription no longer lists,
// then rebuild the `stats:mirrorCopies` counter exactly.
crons.daily(
  'mirror-copies-reconcile',
  { hourUTC: 4, minuteUTC: 20 },
  internal.mirrorCopies.reconcile,
  {},
);

// Edges (docs/edges.md): re-kick stale rotations, settle edges with an
// unknown external outcome (discover before anything allocating runs again),
// refresh provider health, turn drained edges into destroy runs, top the
// published pool / standbys up (config-gated), and finish origin deletes.
// Server management: release ops that never sent, mark interrupted ones as
// unknown, and look again at every open op. It never sends anything.
// Server-name families: check due names against their family's target (rate-limited),
// and start FCP's own test of sends that wait on a node (`edge.sni.autoConfirm`, off by default).
// Gated in V8 (cronGates.ts): the Node checks start only when a name is due.
crons.interval('sni-qualify', { minutes: 5 }, internal.cronGates.sniQualify, {});
// Cover-site routers (convex/sniRouter.ts): idle unless a transport has one.
crons.interval('sni-router', { minutes: 5 }, internal.cronGates.sniRouter, {});
// Attributed report counts are a short-lived hint: delete what left the window.
crons.interval('sni-report-sweep', { hours: 24 }, internal.sniReports.sweep, {});
// Checks of names from inside opted-in countries: sweep, then at most one batch
// per tick within the hourly budget (dormant until switched on per country).
crons.interval('sni-vantage', { minutes: 10 }, internal.sniVantage.tick, {});
// Finding names: keep the top-sites sweep's chain alive, start the next sweep
// when due, and schedule one check run and one certificate-transparency read
// (dormant until switched on; docs/edges.md "Finding names").
crons.interval('sni-hunt', { minutes: 10 }, internal.sniHunt.tick, {});
// Networks: read each network's announced ranges once a day (the request
// carries the ASN only), then learn every location's network from its edges.
crons.interval('edge-networks', { hours: 1 }, internal.edgeNetworks.tick, {});
// Country lists (docs/edges.md "Country lists"): fetch each list whose source
// is due (dormant until `edge.lists.enabled`), and once a day fail crashed
// staging, throw away versions nobody decided on and keep the rows bounded.
crons.interval('country-lists', { hours: 1 }, internal.cronGates.countryLists, {});
crons.daily('country-lists-sweep', { hourUTC: 5, minuteUTC: 50 }, internal.countryLists.sweep, {});

crons.interval('backend-reconcile', { minutes: 5 }, internal.backendWrites.reconcile, {});
// Resume bootstrap workflows an interrupted attempt left pending (docs/servers.md "Node lifecycle").
crons.interval('backend-bootstrap-sweep', { minutes: 5 }, internal.nodeIntents.sweep, {});

crons.interval('edge-reconcile', { minutes: 5 }, internal.edgeReconcile.run, {});
// Reachability probes of FCP's own edge addresses from the configured countries
// (Globalping / check-host.net / RIPE Atlas / internal), within an hourly budget.
crons.interval('edge-probe', { minutes: 5 }, internal.probes.run, {});
// Per-country checks (edgeCountry.ts): decided results past their window lapse,
// grades and every edge's copied state follow (whether or not probes run).
crons.interval('edge-country-expiry', { hours: 1 }, internal.edgeCountry.expire, {});
// Latency ordering (edgeLatency.ts): measured member legs from the probe runs
// that already happen, committed only when they really move.
crons.interval('edge-latency', { hours: 1 }, internal.edgeLatency.refresh, {});
// Settled probe runs are evidence history: keep two weeks, delete in bounded pages.
crons.daily(
  'retention-edge-probes',
  { hourUTC: 4, minuteUTC: 50 },
  internal.probes.sweepFinished,
  {},
);
// The block detector: per-origin scoring of attributed reports, node load and
// probe verdicts; automatic rotation only with edge-level evidence + opt-in.
crons.interval('edge-block-detector', { minutes: 5 }, internal.edgeDetector.run, {});
// Suspicion's retention (convex/edgeTrust.ts): strikes that stopped counting, and
// first exposures of addresses that are gone or no longer trusted.
crons.daily('edge-trust-sweep', { hourUTC: 4, minuteUTC: 55 }, internal.edgeTrust.sweep, {});
// Operator alerts (opt-in, `alerts.*`): new alert-worthy attention items and
// system signals go to the operator's webhook, with reminders and "Resolved"
// (convex/alerts.ts).
crons.interval('alerts-dispatch', { minutes: 5 }, internal.alerts.dispatch, {});
// Destroyed edge rows (ledgers of what existed) and terminal rotation rows are
// history: bounded daily deletes past their windows (30 / 90 days).
crons.daily(
  'retention-edges',
  { hourUTC: 4, minuteUTC: 55 },
  internal.retention.sweepDestroyedEdges,
  {},
);
crons.daily(
  'retention-edge-rotations',
  { hourUTC: 5, minuteUTC: 0 },
  internal.retention.sweepEdgeRotations,
  {},
);
// The servers and edges workflow rows (ledger ops, name rollouts, setup and
// activation runs, Host hides, port changes, maintenance holds, obligations):
// terminal rows past their window, never one something still reads
// (convex/retention.ts).
crons.daily(
  'retention-panel-ops',
  { hourUTC: 5, minuteUTC: 5 },
  internal.retention.sweepPanelOps,
  {},
);
crons.daily(
  'retention-sni-rollouts',
  { hourUTC: 5, minuteUTC: 10 },
  internal.retention.sweepSniRollouts,
  {},
);
crons.daily(
  'retention-edge-setup-runs',
  { hourUTC: 5, minuteUTC: 15 },
  internal.retention.sweepEdgeSetupRuns,
  {},
);
crons.daily(
  'retention-activation-runs',
  { hourUTC: 5, minuteUTC: 20 },
  internal.retention.sweepActivationRuns,
  {},
);
crons.daily(
  'retention-edge-host-hides',
  { hourUTC: 5, minuteUTC: 25 },
  internal.retention.sweepHostHides,
  {},
);
crons.daily(
  'retention-port-changes',
  { hourUTC: 5, minuteUTC: 30 },
  internal.retention.sweepPortChanges,
  {},
);
crons.daily(
  'retention-maintenance-holds',
  { hourUTC: 5, minuteUTC: 40 },
  internal.retention.sweepMaintenanceHolds,
  {},
);
crons.daily(
  'retention-obligations',
  { hourUTC: 5, minuteUTC: 45 },
  internal.retention.sweepObligations,
  {},
);

// Where members connect from (convex/memberCountry.ts): the own-exit set the
// fronted route compares a client address with (hourly), and the guesses past
// their sticky window or kept while detection is off (daily).
crons.interval('own-exits-refresh', { hours: 1 }, internal.ownExits.refresh, {});
crons.daily(
  'region-seen-expire',
  { hourUTC: 5, minuteUTC: 35 },
  internal.memberCountry.sweepGuesses,
  {},
);
// Keys by country (convex/countryKeyCounts.ts): recount the `stats:countryKeys`
// counter the Countries pages read, after the guesses above were forgotten.
crons.daily(
  'country-keys-reconcile',
  { hourUTC: 5, minuteUTC: 45 },
  internal.countryKeyCounts.reconcile,
  {},
);

// Keys per node (lib/nodeKeyCounts.ts): the counter moves with every pin,
// state, server or placement write; the recount rebuilds it exactly, healing
// any missed bump, and runs once after every deploy too (seed:seedCutover).
crons.daily(
  'node-keys-reconcile',
  { hourUTC: 5, minuteUTC: 55 },
  internal.nodeKeyCounts.reconcile,
  {},
);

// Config donations (convex/configDonations.ts): keep each platform's configs at
// the number asked for and their links at a working address. Ten minutes is
// well inside the shortest time an old address keeps answering (a blocked
// one's two-hour drain). Does nothing until an admin sets a platform up.
crons.interval('config-donations', { minutes: 10 }, internal.configDonations.cronRun, {});

// The 24-hour check bars (convex/checkHistory.ts): a series nothing wrote to
// for a day has nothing left to show.
crons.daily(
  'retention-check-history',
  { hourUTC: 4, minuteUTC: 55 },
  internal.checkHistory.sweep,
  {},
);

export default crons;
