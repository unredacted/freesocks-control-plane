#!/usr/bin/env bash
# In-stack deploy: read the admin key the keygen service wrote, push the Convex
# functions, apply the deployment env from .env.convex, auto-generate any missing
# random secrets, then seed. Idempotent, so it is safe to re-run on every `up`.
# Runs as a one-shot service that exits 0 on success (check
# `docker compose ... logs deployer`).
set -euo pipefail

KEY_FILE="${KEY_FILE:-/keys/admin_key}"
CONVEX_ENV_FILE="${CONVEX_ENV_FILE:-/run/convex.env}"
export CONVEX_SELF_HOSTED_URL="${CONVEX_SELF_HOSTED_URL:-http://backend:3210}"

# Pure-random secrets with no external dependency: the deployer generates these
# ONCE (see the auto-gen pass below) so a fresh deploy needs no manual
# `openssl rand` + paste. Everything else (CAP_*, REMNAWAVE_*, processor keys) is
# an external credential and must be supplied — a CHANGE_ME for those still errors.
AUTO_GEN_SECRETS="SESSION_SIGNING_KEY ADMIN_SESSION_SIGNING_KEY ADMIN_BOOTSTRAP_SECRET IP_HASH_SALT ACCOUNT_ID_PEPPER"

rand_hex32() {
  bun -e 'process.stdout.write([...crypto.getRandomValues(new Uint8Array(32))].map((b) => b.toString(16).padStart(2, "0")).join(""))'
}
set_deployment_env() {
  printf '%s' "$2" | bunx convex env set "$1" >/dev/null
}
is_auto_gen() {
  case " ${AUTO_GEN_SECRETS} " in *" $1 "*) return 0 ;; *) return 1 ;; esac
}
# Run a function, retrying when it fails. The counter reconciles page through a
# traffic-scaled table while live sign-ups bump the same counter row, so on a
# busy deployment a page can lose every write-conflict retry and fail the whole
# run; a fresh run starts over and usually passes. Only for idempotent functions.
# Attempts and the first wait come from DEPLOY_RETRY_ATTEMPTS (default 3) and
# DEPLOY_RETRY_WAIT (seconds, default 15, doubling).
run_with_retry() {
  local fn="$1" args="$2"
  local attempts="${DEPLOY_RETRY_ATTEMPTS:-3}" wait="${DEPLOY_RETRY_WAIT:-15}" n=1
  until bunx convex run "${fn}" "${args}"; do
    if [ "${n}" -ge "${attempts}" ]; then
      echo "[deploy] ERROR: ${fn} failed ${attempts} times" >&2
      return 1
    fi
    echo "[deploy]   ${fn} failed (attempt ${n} of ${attempts}); retrying in ${wait}s" >&2
    sleep "${wait}"
    n=$((n + 1))
    wait=$((wait * 2))
  done
}

echo "[deploy] reading admin key from ${KEY_FILE}"
admin_key=""
for _ in $(seq 1 30); do
  if [ -s "${KEY_FILE}" ]; then
    # The key line is `<instance>|<hex>`; ignore the "Admin key:" banner line.
    admin_key="$(grep '|' "${KEY_FILE}" | tail -n1 | tr -d '[:space:]')"
    [ -n "${admin_key}" ] && break
  fi
  sleep 1
done
if [ -z "${admin_key}" ]; then
  echo "[deploy] ERROR: no admin key in ${KEY_FILE} (did keygen run?)" >&2
  exit 1
fi
export CONVEX_SELF_HOSTED_ADMIN_KEY="${admin_key}"

# A4: a fast convex-only type gate so a type-broken checkout can't deploy. Scoped
# to convex/ ON PURPOSE: the full monorepo `bun run typecheck` (tsc -b + svelte-check)
# is memory-hungry and OOM-killed the deployer (exit 137) before it could deploy. The
# client + shared contracts are ALREADY gated in this same `up` by the web image build
# (`bun run build` = tsc -b + vite; a type error there fails the build and aborts the
# up) and by CI (.github/workflows/ci.yml). `convex deploy` below also typechecks
# convex/, so this is belt-and-suspenders — clear errors before the (slower) deploy.
# Set DEPLOY_SKIP_TYPECHECK=true to bypass in an emergency.
if [ "${DEPLOY_SKIP_TYPECHECK:-false}" != "true" ]; then
  echo "[deploy] typechecking convex/ before deploy"
  bunx tsc -p convex/tsconfig.json --noEmit
fi

# Apply the deployment env BEFORE `convex deploy`: freshly-pushed functions read
# their env from the first request, so a deploy-first order left a window where
# new code requiring a NEW env var errors until the env pass below ran. `convex
# env set` needs no functions deployed, so this order is strictly safer.
if [ -f "${CONVEX_ENV_FILE}" ]; then
  echo "[deploy] applying deployment env from ${CONVEX_ENV_FILE}"
  while IFS= read -r line || [ -n "${line}" ]; do
    case "${line}" in '' | \#*) continue ;; esac
    key="${line%%=*}"
    val="${line#*=}"
    [ "${key}" = "${line}" ] && continue # line had no '='
    val="${val%\"}"
    val="${val#\"}" # strip optional surrounding double quotes
    case "${val}" in *CHANGE_ME*)
      # An auto-generatable secret left as a placeholder is fine — the pass below
      # fills it. Any other CHANGE_ME is a real external credential and must be set.
      if is_auto_gen "${key}"; then
        continue
      fi
      echo "[deploy] ERROR: ${key} still has a CHANGE_ME placeholder; fill .env.convex" >&2
      exit 1
      ;;
    esac
    if ! set_deployment_env "${key}" "${val}"; then
      echo "[deploy] ERROR: failed to set deployment env ${key}" >&2
      exit 1
    fi
    echo "[deploy]   env set ${key}"
  done <"${CONVEX_ENV_FILE}"
else
  echo "[deploy] WARNING: ${CONVEX_ENV_FILE} not found; skipping env (create .env.convex)"
fi

# FCP's own client check: the secret lives in the compose env (.env.beta), which
# the edge-client-check service reads too, so the two can never differ. Unset
# here leaves the deployment's value alone (and the service refuses every call).
if [ -n "${EDGE_CLIENT_CHECK_SECRET:-}" ]; then
  case "${EDGE_CLIENT_CHECK_SECRET}" in *CHANGE_ME*)
    echo "[deploy] ERROR: EDGE_CLIENT_CHECK_SECRET still has a CHANGE_ME placeholder; fill .env.beta" >&2
    exit 1
    ;;
  esac
  if ! set_deployment_env EDGE_CLIENT_CHECK_SECRET "${EDGE_CLIENT_CHECK_SECRET}"; then
    echo "[deploy] ERROR: failed to set deployment env EDGE_CLIENT_CHECK_SECRET" >&2
    exit 1
  fi
  echo "[deploy]   env set EDGE_CLIENT_CHECK_SECRET (from the compose env)"
fi

if [ -n "${HPKE_EPOCH_STORE_URL:-}" ]; then
  : "${HPKE_EPOCH_STORE_TOKEN:?missing private epoch seed store token}"
  set_deployment_env HPKE_EPOCH_STORE_URL "$HPKE_EPOCH_STORE_URL"
  set_deployment_env HPKE_EPOCH_STORE_TOKEN "$HPKE_EPOCH_STORE_TOKEN"
fi

# Auto-generate the pure-random secrets that are still unset. GENERATE-ONCE: only
# set a secret the deployment doesn't already have — NEVER regenerate (rotating
# ACCOUNT_ID_PEPPER would invalidate every account number; SESSION_SIGNING_KEY,
# every session). A real value set from .env.convex above is already present, so
# it's left untouched. Skipped entirely if the env list can't be read (so a
# transient failure can't trigger a destructive regenerate).
echo "[deploy] ensuring auto-generated secrets exist"
if existing_env="$(bunx convex env list 2>/dev/null)"; then
  for name in ${AUTO_GEN_SECRETS}; do
    if printf '%s\n' "${existing_env}" | grep -q "^${name}="; then
      continue # already set — persisted in the deployment; leave it
    fi
    if ! rand_hex32 | bunx convex env set "${name}" >/dev/null; then
      echo "[deploy] ERROR: failed to generate deployment secret ${name}" >&2
      exit 1
    fi
    echo "[deploy]   generated ${name}"
  done
else
  echo "[deploy] WARNING: could not list deployment env; skipping secret auto-generation" >&2
fi

# Node-runtime guard for the "use node" actions: the backend image decides which
# Node runs them (its .nvmrc), and the npm packages those actions import declare
# a floor (scripts/node-floor.mjs derives the highest one). A backend below the
# floor would fail at the first provider/probe call in production, so refuse
# loudly — and BEFORE the push whenever the running deployment already exposes
# the probe function (every release after the one that introduced it), so
# incompatible code is never published first. The very first deploy of the guard
# can only check after its own push. DEPLOY_SKIP_NODE_FLOOR=true bypasses.
# netOps:runtimeInfo is the probe; a deployment from before it moved there
# answers on edgeProviderOps:runtimeInfo (read before the push only).
read_backend_node_from() {
  bunx convex run "$1" '{}' 2>/dev/null |
    bun -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{try{console.log(JSON.parse(s).nodeVersion??"")}catch{console.log("")}})' || true
}
read_backend_node() {
  local v
  v="$(read_backend_node_from netOps:runtimeInfo)"
  if [ -z "${v}" ]; then v="$(read_backend_node_from edgeProviderOps:runtimeInfo)"; fi
  printf '%s\n' "${v}"
}
check_node_floor() {
  # $1 = observed version, $2 = stage label
  if ! bun scripts/node-floor.mjs --check "$1"; then
    echo "[deploy] ERROR ($2): backend Node $1 is below the action-dependency floor; update the convex-backend image pin" >&2
    exit 1
  fi
}
if [ "${DEPLOY_SKIP_NODE_FLOOR:-false}" != "true" ]; then
  echo "[deploy] pre-push check of the backend's Node runtime for \"use node\" actions"
  node_version="$(read_backend_node)"
  if [ -n "${node_version}" ]; then
    check_node_floor "${node_version}" "before push"
  else
    echo "[deploy]   runtime probe not available yet on this deployment; checking after the push"
  fi
fi

echo "[deploy] pushing functions to ${CONVEX_SELF_HOSTED_URL}"
# --skip-large-indexes-check: from convex 1.47.0 a push that adds an index on a
# table of 100k+ documents asks for confirmation, and with no TTY (this
# container) the CLI exits 1 instead, leaving the backend on the old code.
# Deleting such an index already failed that way. The flag lets both through:
# an added index blocks the deploy until it is backfilled, as before 1.47. To
# not block, mark the index `staged: true` and drop that in a later push.
bunx convex deploy -y --skip-large-indexes-check

if [ "${DEPLOY_SKIP_NODE_FLOOR:-false}" != "true" ]; then
  echo "[deploy] checking the backend's Node runtime for \"use node\" actions"
  node_version="$(read_backend_node)"
  if [ -z "${node_version}" ]; then
    echo "[deploy] ERROR: could not read the backend Node version (netOps:runtimeInfo)" >&2
    exit 1
  fi
  check_node_floor "${node_version}" "after push"
fi

if [ -n "${HPKE_EPOCH_STORE_URL:-}" ]; then
  bunx convex run lib/hpkeCrypto:initializeEpochStore '{}'
fi

echo "[deploy] seeding tiers + settings (+ Remnawave instance if REMNAWAVE_* is set)"
bunx convex run seed:seedCutover '{}'

# Recompute the user-status counter (feeds /admin/status) so it starts consistent.
# Idempotent; also self-healed by a daily cron.
echo "[deploy] reconciling the user-status counter"
run_with_retry userStats:reconcileUserCounts '{}'
# Same for the session counter (statusSummary's PoP readiness tally): builds the
# row from nothing on the first deploy that ships it, self-heals after.
echo "[deploy] reconciling the session counter"
run_with_retry userStats:reconcileSessionCounts '{}'
# The mirror sync ledger: give every mirror without ledger rows its rows (on
# every deploy: idempotent, nothing uploaded; a rollback may have added some),
# so the mirror passes, which page the ledger, reach every mirror.
echo "[deploy] seeding the mirror sync ledger"
bunx convex run storage:seedMirrorLedger '{}'

echo "[deploy] OK"
# First-run reminder: the first admin registers a passkey at /admin using the
# bootstrap secret. Only printed while NO admin credential exists yet — after
# bootstrap the secret is inert (the ceremony is locked), and printing it into
# the deploy log on every deploy just leaves it sitting in retained logs.
has_admins="$(bunx convex run admins:bootstrapStatus '{}' 2>/dev/null | bun -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{try{console.log(JSON.parse(s).hasAdmins===true)}catch{console.log("unknown")}})' || echo unknown)"
if [ "${has_admins}" = "false" ]; then
  bootstrap_secret="$(bunx convex env get ADMIN_BOOTSTRAP_SECRET 2>/dev/null | tr -d '[:space:]' || true)"
  echo "[deploy] ---------------------------------------------------------------"
  echo "[deploy] First admin passkey: open https://<your-site>/admin and enter the"
  echo "[deploy] bootstrap secret below. It locks forever once a passkey exists."
  if [ -n "${bootstrap_secret}" ]; then
    echo "[deploy]   ADMIN_BOOTSTRAP_SECRET = ${bootstrap_secret}"
  else
    echo "[deploy]   (couldn't read it here — retrieve from the Convex dashboard's"
    echo "[deploy]    Settings → Environment Variables, or on-host: bunx convex env get"
    echo "[deploy]    ADMIN_BOOTSTRAP_SECRET)"
  fi
  echo "[deploy] ---------------------------------------------------------------"
else
  echo "[deploy] an admin passkey already exists (or status unreadable) — not"
  echo "[deploy] printing the bootstrap secret. Nothing else to do."
fi
