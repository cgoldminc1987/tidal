# Tidal — Aegis Open-Loop Processor Suite (v8.2.0)

Accounts, virtual cards, JIT card authorization, Interac / EFT / internal rails,
FINTRAC 24‑hour flags and a CSV ledger, running on **Cloudflare Workers + D1**:
no server, no tunnel, no Python venv.

## One-click deploy

### Option A: Deploy to Cloudflare button

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/cgoldminc1987/tidal)

Requires this repo to be **public** (Cloudflare has to clone it). One click
creates the Worker and the D1 database, runs the migrations, and asks for a single
value: your **operator PIN** (`UI_LOCK_PIN`). The signing keys are generated
automatically on first run. Generate your API key from the console
(**Overview → API access**).

### Option B: one command

```bash
./deploy.sh
```

(or `npm run oneclick`). It installs dependencies, signs you in to Cloudflare,
creates or reuses the `tidal-db` D1 database, applies migrations, deploys, generates
any missing secrets (saved once to `.tidal-credentials`, chmod 600) and runs a smoke
test. Running it again is safe: it never rotates existing secrets.

Optional environment variables for `deploy.sh`: `CLOUDFLARE_ACCOUNT_ID`, `WORKER_NAME`,
`DB_NAME`, `UI_LOCK_PIN`, `LITHIC_API_KEY`, `VOPAY_ACCOUNT_ID`, `VOPAY_API_KEY`,
`VOPAY_SHARED_SECRET`, `VOPAY_API_BASE`.

## Live vs simulated rails

| Rail | Live when | Otherwise |
|---|---|---|
| Card issuing | `LITHIC_API_KEY` secret set (`LITHIC_ENV` = `production` \| `sandbox`) | `AEGIS_PROGRAM_CORE`: Luhn-valid numbers that work only on this ledger |
| Interac e-Transfer (send) | `VOPAY_ACCOUNT_ID`, `VOPAY_API_KEY`, `VOPAY_SHARED_SECRET` **and** `VOPAY_API_BASE` set | `AEGIS_INTERAC_BRIDGE`: simulated, no e-Transfer is sent |
| Bank EFT (CAD payout) | Same four VoPay values | `AEGIS_EFT_BRIDGE`: simulated. Recipients on this ledger always settle as book transfers |
| Internal instant | Always live, as a book transfer on this ledger | — |

### Getting VoPay

VoPay issues an **Account ID, API key, shared secret and API host** after it approves your
business (its own KYB onboarding). Nothing in this repo can shortcut that. Once you have them:

```bash
npx wrangler secret put VOPAY_ACCOUNT_ID
npx wrangler secret put VOPAY_API_KEY
npx wrangler secret put VOPAY_SHARED_SECRET
npx wrangler secret put VOPAY_API_BASE      # the host VoPay gave you, e.g. https://<your-host>.vopay.com
```

For VoPay's test server, skip `VOPAY_API_BASE` and set `VOPAY_ENV` to `sandbox` in
`wrangler.jsonc`. Tidal never guesses a production host. Without `VOPAY_API_BASE` (or
sandbox) the rails stay simulated and `/health` says what is missing.

Live payout behaviour: funds are reserved first (`PENDING`), then VoPay is called.
- **Accepted** → `TRANSMITTED` (VoPay accepted it; an EFT can still be returned by the receiving bank later).
- **Refused** (HTTP 4xx or `Success: false`) → `FAILED` and the debit is reversed.
- **Unknown** (timeout, HTTP 5xx, unreadable reply) → stays `PENDING`, funds stay held, API answers **202**. Check the VoPay dashboard for the client reference (the transfer ID) before doing anything else. It is never reversed on a guess, and a retry with the same idempotency key does not resend.

Not built yet: VoPay status webhooks, so `TRANSMITTED` does not flip to settled or returned by itself.

Every response and every ledger row carries `mode`, and `simulated: true` wherever no
real money moved. When a live provider is configured and rejects a call, the API
returns **502** and posts nothing. It never falls back silently to simulated mode.
For Interac, funds are reserved first (status `PENDING`) and then either marked
`TRANSMITTED` or reversed (`FAILED`).

Opening balances are unfunded book entries (`BOOK_ENTRY_UNFUNDED`).

## API

All `/v1` endpoints need the `X-API-Key` header (or the console's PIN session).

| Method | Path | Body / query |
|---|---|---|
| GET | `/health` | — |
| POST | `/v1/accounts` | `holder_name`, `email?`, `currency?` CAD\|USD, `institution_number?`, `transit_number?`, `initial_deposit_cents?` |
| GET | `/v1/accounts` · `/v1/accounts/{id or number}` | — |
| POST | `/v1/accounts/verify` | `account_number`, `verification_token` |
| POST/GET | `/v1/payment-methods` | `account_id`, `method_type`, `label`, `raw_identifier` · `?account_id=` |
| POST/GET | `/v1/cards` | `account_id`, `cardholder_name`, `pin`, `bin_prefix?`, `spend_limit_cents?` · `?account_id=` |
| POST | `/v1/cards/status` | `card_id`, `status` ACTIVE\|FROZEN |
| POST | `/v1/auth/jit` | `idempotency_key`, `pan`, `exp_month`, `exp_year`, `cvc`, `pin?`, `amount_cents`, `merchant_name?` |
| POST | `/v1/transfers` | `idempotency_key`, `from_account_number`, `rail`, `recipient`, `amount_cents`, `recipient_name?`, `security_question?`, `security_answer?`, `memo?` |
| GET | `/v1/transfers` | `?account_number=&limit=` |
| GET | `/v1/ledger/export.csv` | `?fintrac=1` for flagged rows only |

```bash
curl -H "X-API-Key: $KEY" -H 'Content-Type: application/json' \
  -d '{"holder_name":"Jane Treasury","initial_deposit_cents":100000}' \
  https://tidal.<your-subdomain>.workers.dev/v1/accounts
```

## Security notes

- PANs, CVCs, PINs and payment-method identifiers are stored only as HMAC-SHA256
  hashes. A PAN and CVC are returned once, when the card is minted.
- Don't change `WEBHOOK_SIGNING_SECRET` after cards are issued. Card lookups depend on it.
- PIN unlock is rate-limited to 5 failures per IP per 15 minutes. Console sessions expire after 8 hours.
- To change the PIN: `npx wrangler secret put UI_LOCK_PIN`.

## Develop

```bash
npm install
npx wrangler d1 migrations apply DB --local
npx wrangler dev                      # http://127.0.0.1:8787
TIDAL_URL=http://127.0.0.1:8787 TIDAL_API_KEY=... npm run smoke   # 30 end-to-end checks
# VoPay rails against a local mock (see the header of test/vopay.mjs for the .dev.vars it needs):
TIDAL_URL=http://127.0.0.1:8787 TIDAL_API_KEY=... npm run test:vopay   # 15 checks
```
