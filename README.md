# Tidal — Aegis Open-Loop Processor Suite (v8.5.3)

Accounts, virtual cards, JIT card authorization, Interac / EFT / US ACH / internal rails,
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
`DB_NAME`, `UI_LOCK_PIN`, `LITHIC_API_KEY`, `LITHIC_ASA_SECRET`, `LITHIC_WEBHOOK_SECRET`,
`COLUMN_API_KEY`, `COLUMN_BANK_ACCOUNT_ID`, `COLUMN_WEBHOOK_SECRET`, `VOPAY_ACCOUNT_ID`,
`VOPAY_API_KEY`, `VOPAY_SHARED_SECRET`, `VOPAY_API_BASE`. Any of them that are set in your shell
are written as Worker secrets (a value you pass replaces the stored one; unset variables change nothing).

## Live vs simulated rails

| Rail | Live when | Otherwise |
|---|---|---|
| Card issuing | `LITHIC_API_KEY` set (Environment `production` \| `sandbox` is a console choice) | `AEGIS_PROGRAM_CORE`: Luhn-valid numbers that work only on this ledger |
| Card decisioning (ledger approves each purchase) | `LITHIC_ASA_SECRET` set **and** Lithic's ASA endpoint pointed at Tidal (see Lithic below) | Lithic cards are created and frozen from Tidal, but purchases are not decided or debited by this ledger |
| US ACH credit (USD) | `COLUMN_API_KEY` **and** `COLUMN_BANK_ACCOUNT_ID` set | `AEGIS_ACH_BRIDGE`: simulated, no ACH is sent |
| Interac e-Transfer (send) | `VOPAY_ACCOUNT_ID`, `VOPAY_API_KEY`, `VOPAY_SHARED_SECRET` **and** `VOPAY_API_BASE` set | `AEGIS_INTERAC_BRIDGE`: simulated, no e-Transfer is sent |
| Bank EFT (CAD payout) | Same four VoPay values | `AEGIS_EFT_BRIDGE`: simulated. Recipients on this ledger always settle as book transfers |
| Pay2.House transfer (PAY2) | `PAY2_KEY_ID`, `PAY2_API_KEY`, `PAY2_PRIVATE_KEY` **and** `PAY2_ACCOUNT_NUMBER` set | Refused (503). There is no simulated mode for this rail |
| Internal instant | Always live, as a book transfer on this ledger | — |

### Adding provider keys: paste them in the console

Unlock the console and open the **Providers** tab. Paste the Column, Lithic, VoPay or Pay2.House values and press
Save; a rail flips to LIVE as soon as its keys are complete. Values are encrypted in D1 (AES-GCM, key
derived from the vault key), are never shown again (only the last 4 characters), can be cleared at any
time, and the endpoints are console-session only: an API key cannot read or change them. A Worker
secret/variable with the same name always wins over a console value. Rotating `VAULT_KEY` makes the
stored values unreadable (they count as not set until re-entered). The console only accepts a VoPay
host under `vopay.com`; use a Worker variable for anything else. Anyone who can unlock the console
can change these, so use a PIN you have not shared.

**Test connection.** Each provider card has a *Test connection* button: one read-only call (Column: read
the bank account; Lithic: list one card; VoPay: read the balance; Pay2.House: read your sending wallet) that answers CONNECTED, REJECTED,
PROBLEM or NO ANSWER, says whether the key is sandbox or production, and whether the rail is on. It never
sends money and never shows a key. (Pay2.House's result does show your wallet balance, so you can see what is really there before funding anything.) **Environment.** Lithic and VoPay each have an Environment
choice (`production` is the default; `sandbox` uses Lithic's sandbox server / VoPay's test server), so a
free sandbox key can be switched on without touching a Worker variable.

Prefer a terminal? `npx wrangler secret put <NAME>` does the same thing.

### Column (US ACH, USD)

`ACH_US` sends an ACH **credit** from your Column bank account to a US account. Recipient format
is `<9-digit ABA>-<account number>` (the ABA checksum is validated); the source Tidal account must
be USD. Add the values in the console's Providers tab, or as Worker secrets (never paste keys into a chat or commit them):

```bash
npx wrangler secret put COLUMN_API_KEY            # test_… = sandbox, live_… = production
npx wrangler secret put COLUMN_BANK_ACCOUNT_ID    # the Column bank account (bacc_…) money is sent from
npx wrangler secret put COLUMN_WEBHOOK_SECRET     # signing secret of the webhook endpoint below
```

In the Column dashboard add a webhook endpoint `https://<your-worker>/webhooks/column` and copy its
signing secret into `COLUMN_WEBHOOK_SECRET`. Tidal verifies the `Column-Signature` HMAC and then:
`ach.outgoing_transfer.completed` → ledger `SETTLED`; `.returned` / `.canceled` → the funds are
credited back to the account and the row becomes `RETURNED` / `CANCELED` (replays cannot credit twice);
any outgoing-transfer event also confirms a transfer left `PENDING` by an unknown outcome, matched
by the idempotency key Tidal sent. Without the webhook secret ACH still sends, but returns are not
picked up automatically.

Checked against Column's API reference: Basic auth with an empty username, `entry_class_code` required,
inline `counterparty` accepted, and `Idempotency-Key` as a header (printable ASCII, up to 255 characters;
Tidal rejects other keys before reserving funds). Column's docs say an originator sending on behalf of end
users needs a Third-Party-Sender agreement with Column, so confirm yours covers sending for the holders of
Tidal accounts. Tidal does not read incoming ACH: Column's docs do not describe attributing an incoming
transfer to a user, so crediting an account stays an operator action (Fund account).

`SETTLED` in the ledger comes from Column's `ach.outgoing_transfer.completed` (the 60-day return window is
over). A return can still arrive until then, and Tidal credits it back exactly once.

Behaviour matches the other live rails: funds are reserved (`PENDING`), Column is called with the
transfer's idempotency key as `Idempotency-Key`, then `TRANSMITTED` (accepted), `FAILED` + reversed
(Column refused with a 4xx), or `PENDING` + funds held + HTTP 202 (timeout, 408, 5xx). Entry class is
`PPD` for people and `CCD` for business names unless you pass `entry_class_code`. Column's own
account approval, limits and US-entity requirements apply; this repo cannot change them.

### Lithic (cards)

With `LITHIC_API_KEY` set, `POST /v1/cards` creates a real Lithic virtual card, and
`POST /v1/cards/status` freezes / unfreezes it at Lithic (`PAUSED` / `OPEN`). Lithic is called first;
if it refuses, the ledger card is left unchanged and the API answers 502. Lithic only returns a card's
PAN and CVV to PCI-compliant programs; otherwise only `last4` and the expiry come back.

**Letting this ledger decide purchases (ASA).** Lithic's Authorization Stream Access sends every card
authorization to one endpoint and waits for an answer (6 second limit). Tidal answers at
`https://<your-worker>/webhooks/lithic/asa`: approved purchases debit the account atomically,
duplicates are idempotent, and it declines for a frozen card, spend limit, insufficient funds or a
non-matching currency (the Lithic program currency must equal the account's, normally USD).
Cards Tidal did not issue are always **declined**. Setup:

1. Retrieve your ASA HMAC secret from Lithic (API reference: *Retrieve the ASA HMAC secret key*;
   until you do, Lithic does not sign ASA requests) and store it: `npx wrangler secret put LITHIC_ASA_SECRET`.
2. Enroll the endpoint (Lithic API `POST /v1/responder_endpoints` with `type: AUTH_STREAM_ACCESS` and
   that URL, or the dashboard).
3. Optional but recommended: create a Lithic event subscription for `card_transaction.updated` pointing
   at `https://<your-worker>/webhooks/lithic/events`, and store its secret as `LITHIC_WEBHOOK_SECRET`.
   Then a voided or expired authorization releases the held funds (`REVERSED`).

> **Warning.** ASA is a single decision point for the Lithic program. If anything else (another app,
> another Worker) already uses ASA on the same Lithic program, enrolling Tidal **replaces** it and Tidal
> will decline that program's other cards. Use a dedicated Lithic program or the sandbox
> (Environment = sandbox in the Providers tab) for Tidal. Tidal never enrolls the endpoint by itself.

Not reconciled yet: settlement amounts that differ from the hold, refunds / returns after settlement,
and incremental-authorization edge cases. `/v1/auth/jit` remains a ledger-side test endpoint and does
not talk to Lithic.

### Pay2.House (transfers to other Pay2.House accounts)

`PAY2` sends money from your Pay2.House wallet to another **Pay2.House account** (`P2U…`) over the
documented API (`/api/transfers/create`). Create a key at `pay2.house/keys/prepare`: it gives you a **Key ID**,
an **API key** and a **private key (PEM)**. In the Providers tab paste those three, plus the
**Pay2.House account to send from** (`P2U…`), and save. Test connection reads that wallet (never sends money,
shows the wallet balance) and tells you CONNECTED / REJECTED / NO ANSWER.

What it does and does not do:

- **Only Pay2.House → Pay2.House.** The recipient must be a `P2U…` account. It does not pay out to a bank,
  card or crypto address, and it does not collect payments or deposits.
- **Same currency.** The Tidal account you send from must be in the same currency as the Pay2.House wallet;
  a mismatch is refused before anything is debited. The wallet balance is checked first too.
- **No sandbox.** Pay2.House documents none, so the first transfer is real money: send a small one.
  Amounts are sent as decimals in currency units (12.50), which is how the documentation's examples read.
- **Money safety.** Funds are reserved first (`PENDING`), then the transfer is created. Confirmed →
  `SETTLED`; accepted but not yet confirmed → `TRANSMITTED`; refused (a documented error code) →
  `FAILED` and credited back; a timeout or unreadable reply → stays `PENDING`, funds held, API answers **202**.
  Pay2.House has no idempotency field, so Tidal never resends, and puts the transfer ID in the transfer
  comment so it can find it again.
- **Check pending transfers** (Providers tab, or `POST /v1/admin/pay2/reconcile`) follows every open
  Pay2.House transfer: confirmed ones settle, failed ones are credited back, and ones whose reply was lost
  are matched to Pay2.House's history by the transfer ID. A transfer it cannot find is listed as
  *unresolved* and is **never reversed automatically**; you decide (check the Pay2.House statement)
  and use "It went through" / "It did not: give the money back" (`POST /v1/admin/transfers/resolve`,
  console session only, needs a written reason).
- If Test connection says REJECTED with a firewall hint, Pay2.House's own protection is blocking
  Cloudflare Workers; ask Pay2.House support to allow it.

Not built: Pay2.House payment links / deposits, their `Pay2-House-Signature` webhook, and card issuing.

**Relay (only if Pay2.House blocks Cloudflare Workers).** If Test connection reports `HTTP 403 … something in
front of the API (not a Pay2.House error message)` with a Cloudflare Ray ID, Pay2.House's own firewall is
rejecting requests that come from Workers. The fix on their side is an allow rule; the fix on ours is
`relay/pay2-relay`: a tiny forwarder you deploy on a host that is not Cloudflare Workers (a Supabase Edge
Function, AWS Lambda, Deno Deploy, Cloud Run). Tidal still signs every request itself and hands the finished
request to the relay, so **the relay holds no Pay2.House keys**: only a shared relay secret. It is not an open
proxy: it needs that secret (constant-time check), forwards only the four API paths Tidal uses, accepts
exactly one form shape (`sign_token` + `api_key`), talks to one upstream host, never follows redirects, never
retries and never logs bodies. Deploy it (Supabase: `verify_jwt` **off**, secret `RELAY_SECRET` at least 24
characters), then fill in the two optional fields on the Pay2.House card: **Relay address** (https on
`supabase.co`, `on.aws`, `deno.dev` or `run.app`) and **Relay secret**. Notes: the relay sees your API key and
each signed request, so only point Tidal at a relay you control; if the relay is down or unreachable, a transfer
fails before anything is debited, and if it is cut mid-transfer the transfer stays `PENDING` as usual (no resend,
use **Check pending transfers**). A free Supabase project pauses when idle, so check Test connection before
relying on it.


### Getting VoPay

VoPay issues an **Account ID, API key, shared secret and API host** after it approves your
business (its own KYB onboarding). Nothing in this repo can shortcut that. Once you have them:

```bash
npx wrangler secret put VOPAY_ACCOUNT_ID
npx wrangler secret put VOPAY_API_KEY
npx wrangler secret put VOPAY_SHARED_SECRET
npx wrangler secret put VOPAY_API_BASE      # the host VoPay gave you, e.g. https://<your-host>.vopay.com
```

For VoPay's test server, skip `VOPAY_API_BASE` and choose Environment = sandbox in the Providers
tab. Tidal never guesses a production host. Without `VOPAY_API_BASE` (or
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

### Funding is locked while a live rail is on

Ledger balances are book entries. To stop a balance that was never deposited from spending real money,
Tidal treats a rail as "live money" when Column ACH, VoPay, Pay2.House, or Lithic purchase decisioning (API key + ASA
secret) is configured. While that is true:

- `POST /v1/accounts` refuses `initial_deposit_cents > 0` (422, `funding_locked`); omit it and the
  account opens at zero.
- The only way to raise a balance is **Accounts → Fund account** in the console
  (`POST /v1/admin/accounts/fund`, console session only; an API key gets 403). It needs a written reason,
  is idempotent, and writes a ledger entry with mode `OPERATOR_FUNDING` that shows up in the CSV export.
  Do it only after real money has actually arrived in your bank account.
- `/health` reports `config.funding_locked`, and `config.unfunded_opening_cents`: the balance still held by
  accounts that were opened with an unfunded book-entry deposit **before** a live rail was switched on.
  That money becomes spendable for real, so the console shows a warning for it. Test with simulated rails
  and a fresh ledger, or fund only what is real.

With every rail simulated, opening balances work as before (`BOOK_ENTRY_UNFUNDED`).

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
| POST | `/v1/transfers` | `idempotency_key`, `from_account_number`, `rail` INTERNAL_INSTANT\|INTERAC_ETRANSFER\|BANK_EFT\|ACH_US\|PAY2, `recipient`, `amount_cents`, `recipient_name?`, `security_question?`, `security_answer?`, `account_type?` checking\|savings, `entry_class_code?` PPD\|CCD, `memo?` |
| GET/POST | `/v1/admin/providers` · `/v1/admin/providers/clear` | Console session only: list credential sources, save `{values: {NAME: value}}`, clear `{names: []}`. Values are never returned |
| POST | `/v1/admin/pay2/reconcile` | Follow open Pay2.House transfers (settle / credit back / adopt); never reverses a transfer it cannot find |
| POST | `/v1/admin/transfers/resolve` | Console session only: `transfer_id`, `outcome` SETTLED\|FAILED, `reason` (for a stuck live-rail transfer) |
| POST | `/v1/admin/accounts/fund` | Console session only: `account_number`, `amount_cents`, `reason`, `idempotency_key?` |
| POST | `/webhooks/column` · `/webhooks/lithic/asa` · `/webhooks/lithic/events` | Provider-signed (no API key); disabled until the matching secret is set |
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
# Provider rails against local mocks (the header of each file lists the .dev.vars it needs):
TIDAL_URL=http://127.0.0.1:8787 TIDAL_API_KEY=... npm run test:vopay   # 19 checks
TIDAL_URL=... TIDAL_API_KEY=... COLUMN_WEBHOOK_SECRET=... ASA_SECRET=... EVENTS_SECRET=... PIN=... npm run test:column-lithic   # 63 checks (accounts are funded through the console)
TIDAL_URL=... TIDAL_API_KEY=... PIN=... npm run test:providers   # 48 checks (console-stored credentials + funding lock)
TIDAL_URL=... TIDAL_API_KEY=... PIN=... npm run test:pay2   # 60 checks (mock Pay2.House; .dev.vars needs PAY2_API_BASE=http://127.0.0.1:8803)
# Same suite through the relay (77 checks): add PAY2_RELAY_URL=http://127.0.0.1:8804/ and PAY2_RELAY_SECRET=relay-secret-for-tests-0123456789 to .dev.vars, then RELAY=1 …
```
