#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
# Tidal — one-command deploy to Cloudflare (Workers + D1).
#
#   ./deploy.sh            (or: npm run oneclick)
#
# Idempotent: safe to re-run. It will
#   1. install dependencies
#   2. sign in to Cloudflare if needed (browser login, or CLOUDFLARE_API_TOKEN)
#   3. find or create the D1 database and wire it into wrangler.jsonc
#   4. apply D1 migrations
#   5. deploy the Worker
#   6. set any missing secrets (generated once, saved to .tidal-credentials)
#   7. smoke-test /health and print the URL
#
# Optional environment variables:
#   CLOUDFLARE_ACCOUNT_ID   pick the account when you have more than one
#   WORKER_NAME             default: tidal
#   DB_NAME                 default: tidal-db
#   UI_LOCK_PIN             console PIN (random 6 digits if unset; used only on first deploy)
#   LITHIC_API_KEY (sandbox or production is chosen in the console) → live card issuing
#   LITHIC_ASA_SECRET, LITHIC_WEBHOOK_SECRET                → let the ledger decide Lithic purchases / release voids
#   COLUMN_API_KEY, COLUMN_BANK_ACCOUNT_ID, COLUMN_WEBHOOK_SECRET → live US ACH credits (USD)
#   VOPAY_ACCOUNT_ID, VOPAY_API_KEY, VOPAY_SHARED_SECRET,
#   VOPAY_API_BASE (host VoPay gave you; or pick sandbox in the console)  → live Interac e-Transfer + bank EFT
#   PAY2_KEY_ID, PAY2_API_KEY, PAY2_PRIVATE_KEY (PEM), PAY2_ACCOUNT_NUMBER (P2U…)  → live Pay2.House transfers
#     (PAY2_PRIVATE_KEY is a multi-line PEM; the console's Providers tab is the easier way to paste it)
# ─────────────────────────────────────────────────────────────────────────────
set -euo pipefail
cd "$(dirname "$0")"

WORKER_NAME="${WORKER_NAME:-tidal}"
DB_NAME="${DB_NAME:-tidal-db}"
CRED_FILE=".tidal-credentials"
export WRANGLER_HIDE_BANNER=true
W() { npx --no-install wrangler "$@"; }
say() { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }
rand_hex() { node -e "console.log(require('crypto').randomBytes($1).toString('hex'))"; }
rand_b64() { node -e "console.log(require('crypto').randomBytes($1).toString('base64'))"; }

command -v node >/dev/null || { echo "Node.js 18+ is required (https://nodejs.org)"; exit 1; }

say "1/7 Installing dependencies"
if [ -f package-lock.json ]; then npm ci --no-audit --no-fund; else npm install --no-audit --no-fund; fi

say "2/7 Checking Cloudflare authentication"
if ! W whoami >/dev/null 2>&1; then
  if [ -n "${CLOUDFLARE_API_TOKEN:-}" ]; then echo "CLOUDFLARE_API_TOKEN is set but invalid."; exit 1; fi
  W login
fi
W whoami | grep -Ei 'logged in|account' | head -5 || true

say "3/7 D1 database '$DB_NAME'"
find_db_id() {
  W d1 list --json 2>/dev/null | node -e '
    let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{
      try{const j=JSON.parse(s.slice(s.indexOf("[")));const db=j.find(x=>x.name===process.argv[1]);process.stdout.write(db?db.uuid:"")}catch{}})' "$DB_NAME"
}
DB_ID="$(find_db_id)"
if [ -z "$DB_ID" ]; then
  W d1 create "$DB_NAME" >/dev/null
  DB_ID="$(find_db_id)"
fi
[ -n "$DB_ID" ] || { echo "Could not create or find D1 database $DB_NAME"; exit 1; }
node -e '
  const fs=require("fs");let c=fs.readFileSync("wrangler.jsonc","utf8");
  c=c.replace(/"name":\s*"[^"]*"/,`"name": "${process.argv[1]}"`)
     .replace(/"database_name":\s*"[^"]*"/,`"database_name": "${process.argv[2]}"`)
     .replace(/"database_id":\s*"[^"]*"/,`"database_id": "${process.argv[3]}"`);
  fs.writeFileSync("wrangler.jsonc",c);' "$WORKER_NAME" "$DB_NAME" "$DB_ID"
echo "database_id = $DB_ID"

say "4/7 Applying migrations"
W d1 migrations apply DB --remote

say "5/7 Deploying Worker '$WORKER_NAME'"
DEPLOY_OUT="$(W deploy 2>&1 | tee /dev/stderr)"
URL="$(printf '%s' "$DEPLOY_OUT" | grep -Eo 'https://[A-Za-z0-9.-]+\.workers\.dev' | head -1 || true)"

say "6/7 Secrets"
EXISTING="$(W secret list --format json 2>/dev/null | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{try{console.log(JSON.parse(s).map(x=>x.name).join(" "))}catch{console.log("")}})')"
has() { [[ " $EXISTING " == *" $1 "* ]]; }
SECRETS_JSON="$(mktemp)"; trap 'rm -f "$SECRETS_JSON"' EXIT
NEW_CREDS=""
NEW_PIN=""
node -e 'require("fs").writeFileSync(process.argv[1],"{}")' "$SECRETS_JSON"
put() { node -e 'const fs=require("fs");const j=JSON.parse(fs.readFileSync(process.argv[1]));j[process.argv[2]]=process.argv[3];fs.writeFileSync(process.argv[1],JSON.stringify(j))' "$SECRETS_JSON" "$1" "$2"; }

if ! has GATEWAY_API_KEY;        then v="sk_live_aegis_$(rand_hex 16)"; put GATEWAY_API_KEY "$v"; NEW_CREDS+="GATEWAY_API_KEY=$v"$'\n'; fi
if ! has WEBHOOK_SIGNING_SECRET; then v="whsec_aegis_$(rand_hex 16)";   put WEBHOOK_SIGNING_SECRET "$v"; NEW_CREDS+="WEBHOOK_SIGNING_SECRET=$v"$'\n'; fi
if ! has VAULT_KEY;              then v="$(rand_b64 32)";               put VAULT_KEY "$v"; NEW_CREDS+="VAULT_KEY=$v"$'\n'; fi
if ! has UI_LOCK_PIN;            then v="${UI_LOCK_PIN:-$(node -e "console.log(String(require('crypto').randomInt(0,1e6)).padStart(6,'0'))")}"; put UI_LOCK_PIN "$v"; NEW_CREDS+="UI_LOCK_PIN=$v"$'\n'; NEW_PIN="$v"; fi
for k in LITHIC_API_KEY LITHIC_ASA_SECRET LITHIC_WEBHOOK_SECRET COLUMN_API_KEY COLUMN_BANK_ACCOUNT_ID COLUMN_WEBHOOK_SECRET VOPAY_ACCOUNT_ID VOPAY_API_KEY VOPAY_SHARED_SECRET VOPAY_API_BASE PAY2_KEY_ID PAY2_API_KEY PAY2_PRIVATE_KEY PAY2_ACCOUNT_NUMBER; do
  if [ -n "${!k:-}" ]; then put "$k" "${!k}"; echo "setting $k from environment"; fi
done
if [ "$(cat "$SECRETS_JSON")" != "{}" ]; then
  W secret bulk "$SECRETS_JSON"
else
  echo "All secrets already set — nothing to change."
fi
if [ -n "$NEW_CREDS" ]; then
  umask 077
  { echo "# Tidal credentials — generated $(date -u +%FT%TZ) for worker $WORKER_NAME"; printf '%s' "$NEW_CREDS"; echo "URL=${URL:-}"; } >> "$CRED_FILE"
  echo "New credentials saved to $CRED_FILE (chmod 600). Keep this file safe."
fi
# LITHIC_ENV / VOPAY_ENV (production | sandbox) are chosen in the console's Providers tab.
for k in LITHIC_ENV VOPAY_ENV; do
  if [ -n "${!k:-}" ]; then echo "Note: $k is set in the console's Providers tab (Environment), not here."; fi
done

say "7/7 Smoke test"
if [ -n "$URL" ]; then
  # Wait until the new secrets are live (they roll out a few seconds after `secret bulk`).
  out=""
  for i in $(seq 1 20); do
    out="$(curl -fsS "$URL/health" 2>/dev/null || true)"
    if printf '%s' "$out" | grep -q '"ui_pin_configured": true'; then break; fi
    sleep 3
  done
  printf '%s\n' "$out" | head -24
  printf '\n\033[1;32mTidal is live:\033[0m %s\n' "$URL"
  if [ -n "$NEW_PIN" ]; then echo "Console PIN: $NEW_PIN  (also in $CRED_FILE)"; fi
  echo "Open it, unlock with your UI_LOCK_PIN, and you're in."
else
  echo "Deployed. (Could not parse the workers.dev URL from wrangler output — check the dashboard.)"
fi
