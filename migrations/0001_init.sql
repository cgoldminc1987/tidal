-- Tidal / Aegis Open-Loop Processor Suite — D1 schema
-- Mirrors the SQLite schema in the original app.py, plus audit columns
-- (mode, card_id) and the UI unlock rate-limit table.

CREATE TABLE IF NOT EXISTS accounts (
  account_id          TEXT PRIMARY KEY,
  holder_name         TEXT NOT NULL,
  email               TEXT NOT NULL,
  currency            TEXT NOT NULL,
  institution_number  TEXT NOT NULL,
  transit_number      TEXT NOT NULL,
  eft_routing_number  TEXT NOT NULL,
  account_number      TEXT UNIQUE NOT NULL,
  balance_cents       INTEGER NOT NULL DEFAULT 0 CHECK (balance_cents >= 0),
  status              TEXT NOT NULL DEFAULT 'UNVERIFIED',
  verification_token  TEXT NOT NULL,
  created_at          TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS payment_methods (
  pm_id        TEXT PRIMARY KEY,
  account_id   TEXT NOT NULL,
  method_type  TEXT NOT NULL,
  label        TEXT NOT NULL,
  last4        TEXT NOT NULL,
  token_hash   TEXT NOT NULL,
  status       TEXT NOT NULL DEFAULT 'ACTIVE',
  created_at   TEXT NOT NULL,
  FOREIGN KEY (account_id) REFERENCES accounts(account_id)
);

CREATE TABLE IF NOT EXISTS issued_cards (
  card_id              TEXT PRIMARY KEY,
  account_id           TEXT NOT NULL,
  external_card_token  TEXT,
  card_mode            TEXT NOT NULL DEFAULT 'AEGIS_PROGRAM_CORE',
  cardholder_name      TEXT NOT NULL,
  bin_prefix           TEXT NOT NULL,
  pan_masked           TEXT NOT NULL,
  pan_hash             TEXT UNIQUE NOT NULL,
  last4                TEXT NOT NULL,
  exp_month            TEXT NOT NULL,
  exp_year             TEXT NOT NULL,
  cvc_hash             TEXT NOT NULL,
  pin_hash             TEXT NOT NULL,
  spend_limit_cents    INTEGER NOT NULL,
  status               TEXT NOT NULL DEFAULT 'ACTIVE',
  created_at           TEXT NOT NULL,
  FOREIGN KEY (account_id) REFERENCES accounts(account_id)
);

CREATE TABLE IF NOT EXISTS ledger_transfers (
  transfer_id      TEXT PRIMARY KEY,
  idempotency_key  TEXT UNIQUE NOT NULL,
  from_account     TEXT NOT NULL,
  to_account       TEXT NOT NULL,
  amount_cents     INTEGER NOT NULL,
  currency         TEXT NOT NULL,
  rail             TEXT NOT NULL,
  external_ref     TEXT,
  fintrac_flag     INTEGER NOT NULL DEFAULT 0,
  memo             TEXT,
  status           TEXT NOT NULL,
  mode             TEXT NOT NULL DEFAULT 'INTERNAL_LEDGER',
  card_id          TEXT,
  created_at       TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_lt_from_created ON ledger_transfers(from_account, created_at);
CREATE INDEX IF NOT EXISTS idx_lt_to_created   ON ledger_transfers(to_account, created_at);
CREATE INDEX IF NOT EXISTS idx_lt_card         ON ledger_transfers(card_id);
CREATE INDEX IF NOT EXISTS idx_cards_account   ON issued_cards(account_id);
CREATE INDEX IF NOT EXISTS idx_pm_account      ON payment_methods(account_id);

-- Self-bootstrapped instance secrets (used when the matching Worker secret is
-- not set), so a one-click deploy needs nothing but the operator PIN.
CREATE TABLE IF NOT EXISTS system_config (
  key         TEXT PRIMARY KEY,
  value       TEXT NOT NULL,
  updated_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ui_unlock_attempts (
  ip            TEXT PRIMARY KEY,
  window_start  TEXT NOT NULL,
  failures      INTEGER NOT NULL DEFAULT 0
);
