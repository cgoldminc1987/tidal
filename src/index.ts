/**
 * Tidal — Aegis Open-Loop Processor Suite v8.4.0 on Cloudflare Workers + D1.
 *
 * Port of the FastAPI app.py from the Aegis install script. Same models,
 * same field rules, same ledger semantics; SQLite → D1, httpx → fetch.
 *
 * Live rails are used when their credentials are configured as secrets:
 *   LITHIC_API_KEY                                  → card minting via Lithic
 *   VOPAY_ACCOUNT_ID + VOPAY_API_KEY + VOPAY_SHARED_SECRET → Interac e-Transfer via VoPay
 *   COLUMN_API_KEY + COLUMN_BANK_ACCOUNT_ID                → US ACH credits (USD) via Column
 * Without them every external action runs in SIMULATED mode and every
 * response says so (`simulated: true`). No silent live→simulated fallback:
 * if a live provider is configured and rejects a call, the API returns 502
 * and nothing is posted to the ledger.
 */
import UI_HTML from "./ui.html";

export interface Env {
  DB: D1Database;
  GATEWAY_API_KEY?: string;
  WEBHOOK_SIGNING_SECRET?: string;
  VAULT_KEY?: string;
  UI_LOCK_PIN?: string;
  SPONSOR_BIN: string;
  INSTITUTION_CODE: string;
  TRANSIT_CODE: string;
  LITHIC_API_KEY?: string;
  LITHIC_ENV?: string;
  VOPAY_ACCOUNT_ID?: string;
  VOPAY_API_KEY?: string;
  VOPAY_SHARED_SECRET?: string;
  VOPAY_API_BASE?: string;
  VOPAY_ENV?: string;
  LITHIC_API_BASE?: string;
  LITHIC_ASA_SECRET?: string;
  LITHIC_WEBHOOK_SECRET?: string;
  COLUMN_API_KEY?: string;
  COLUMN_BANK_ACCOUNT_ID?: string;
  COLUMN_API_BASE?: string;
  COLUMN_WEBHOOK_SECRET?: string;
}

const APP_TITLE = "Aegis Open-Loop Processor Suite";
const APP_VERSION = "8.4.0";
const FINTRAC_THRESHOLD_CENTS = 1_000_000; // $10,000 in 24h
const SESSION_TTL_MS = 8 * 60 * 60 * 1000;
const UNLOCK_MAX_FAILURES = 5;
const UNLOCK_WINDOW_MS = 15 * 60 * 1000;

// ───────────────────────────── errors & responses ─────────────────────────────

class HttpError extends Error {
  constructor(public status: number, public detail: unknown) {
    super(typeof detail === "string" ? detail : "error");
  }
}

const CORS_HEADERS: Record<string, string> = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, X-API-Key, Authorization, Idempotency-Key",
  "Access-Control-Max-Age": "86400",
};

function json(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" },
  });
}

// ───────────────────────────── crypto helpers ─────────────────────────────

const enc = new TextEncoder();

function hex(buf: ArrayBuffer): string {
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function randomHex(bytes: number): string {
  const a = new Uint8Array(bytes);
  crypto.getRandomValues(a);
  return [...a].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/** Uniform random integer in [0, n) via rejection sampling. */
function randBelow(n: number): number {
  const limit = Math.floor(256 / n) * n;
  const a = new Uint8Array(1);
  for (;;) {
    crypto.getRandomValues(a);
    if (a[0] < limit) return a[0] % n;
  }
}

function randomDigits(len: number): string {
  let s = "";
  for (let i = 0; i < len; i++) s += String(randBelow(10));
  return s;
}

async function hmacHex(secret: string, msg: string): Promise<string> {
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return hex(await crypto.subtle.sign("HMAC", key, enc.encode(msg)));
}

async function sha1Hex(msg: string): Promise<string> {
  return hex(await crypto.subtle.digest("SHA-1", enc.encode(msg)));
}

/** Constant-time string comparison (hash both sides first so lengths match). */
async function safeEqual(a: string, b: string): Promise<boolean> {
  const [ha, hb] = await Promise.all([
    crypto.subtle.digest("SHA-256", enc.encode(a)),
    crypto.subtle.digest("SHA-256", enc.encode(b)),
  ]);
  return crypto.subtle.timingSafeEqual(ha, hb) && a.length === b.length;
}

function b64url(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function b64urlDecode(s: string): Uint8Array {
  const pad = s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4);
  const bin = atob(pad);
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

async function sha256Hex(msg: string): Promise<string> {
  return hex(await crypto.subtle.digest("SHA-256", enc.encode(msg)));
}

/**
 * Instance secrets. A Worker secret wins when set; otherwise a random value is
 * generated once and kept in D1 (system_config), so a one-click deploy works
 * with no secrets besides UI_LOCK_PIN. Do not add/change WEBHOOK_SIGNING_SECRET
 * after cards are issued — card PAN/CVC/PIN hashes depend on it.
 */
let secretCache: { webhook: string; vault: string } | null = null;
async function systemSecrets(env: Env): Promise<{ webhook: string; vault: string }> {
  if (secretCache) return secretCache;
  const ensure = async (key: string) => {
    await env.DB.prepare("INSERT OR IGNORE INTO system_config (key, value, updated_at) VALUES (?1, ?2, ?3)")
      .bind(key, randomHex(32), nowIso())
      .run();
    const r = await env.DB.prepare("SELECT value FROM system_config WHERE key = ?1").bind(key).first<{ value: string }>();
    if (!r) throw new HttpError(503, `Could not initialise ${key}`);
    return r.value;
  };
  const webhook = env.WEBHOOK_SIGNING_SECRET?.trim() || (await ensure("webhook_signing_secret"));
  const vault = env.VAULT_KEY?.trim() || (await ensure("vault_key"));
  secretCache = { webhook, vault };
  return secretCache;
}

/** Python parity: hash_val() = HMAC-SHA256(WEBHOOK_SIGNING_SECRET, val). */
async function hashVal(env: Env, val: string): Promise<string> {
  return hmacHex((await systemSecrets(env)).webhook, val);
}

function newApiKey(): string {
  return `sk_live_aegis_${randomHex(16)}`; // same format as the original install script
}

async function storedApiKeyHash(env: Env): Promise<string | null> {
  const r = await env.DB.prepare("SELECT value FROM system_config WHERE key = 'api_key_sha256'").first<{ value: string }>();
  return r?.value ?? null;
}

function requireSecret(v: string | undefined, name: string): string {
  if (!v || !v.trim()) throw new HttpError(503, `Server misconfigured: secret ${name} is not set`);
  return v.trim();
}

/** Python parity: generate_luhn(prefix, length). */
function generateLuhn(prefix: string, length: number): string {
  const body = [...prefix].map(Number);
  while (body.length < length - 1) body.push(randBelow(10));
  let total = 0;
  [...body].reverse().forEach((d, i) => {
    if (i % 2 === 0) {
      const dd = d * 2;
      total += dd > 9 ? dd - 9 : dd;
    } else total += d;
  });
  return body.join("") + String((10 - (total % 10)) % 10);
}

function luhnValid(pan: string): boolean {
  let total = 0;
  [...pan].reverse().forEach((c, i) => {
    let d = Number(c);
    if (i % 2 === 1) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    total += d;
  });
  return total % 10 === 0;
}

const nowIso = () => new Date().toISOString();

// ───────────────────────────── validation (pydantic parity) ─────────────────────────────

type FieldRule = {
  kind: "str" | "int";
  required?: boolean;
  default?: string | number | null;
  pattern?: RegExp;
  minLen?: number;
  maxLen?: number;
  ge?: number;
  gt?: number;
  nullable?: boolean;
};
type Schema = Record<string, FieldRule>;

function validate(body: unknown, schema: Schema): Record<string, any> {
  if (body === null || typeof body !== "object" || Array.isArray(body)) {
    throw new HttpError(422, [{ loc: ["body"], msg: "Input should be a valid JSON object", type: "model_type" }]);
  }
  const src = body as Record<string, unknown>;
  const out: Record<string, any> = {};
  const errors: { loc: string[]; msg: string; type: string }[] = [];
  for (const [name, rule] of Object.entries(schema)) {
    let v = src[name];
    if (v === undefined || (v === null && !rule.nullable)) {
      if (rule.required) {
        errors.push({ loc: ["body", name], msg: "Field required", type: "missing" });
        continue;
      }
      out[name] = rule.default ?? null;
      continue;
    }
    if (v === null) {
      out[name] = null;
      continue;
    }
    if (rule.kind === "int") {
      if (typeof v !== "number" || !Number.isSafeInteger(v)) {
        errors.push({ loc: ["body", name], msg: "Input should be a valid integer", type: "int_type" });
        continue;
      }
      if (rule.ge !== undefined && v < rule.ge) {
        errors.push({ loc: ["body", name], msg: `Input should be greater than or equal to ${rule.ge}`, type: "greater_than_equal" });
        continue;
      }
      if (rule.gt !== undefined && v <= rule.gt) {
        errors.push({ loc: ["body", name], msg: `Input should be greater than ${rule.gt}`, type: "greater_than" });
        continue;
      }
      out[name] = v;
    } else {
      if (typeof v !== "string") {
        errors.push({ loc: ["body", name], msg: "Input should be a valid string", type: "string_type" });
        continue;
      }
      v = (v as string).trim();
      const s = v as string;
      if (rule.minLen !== undefined && s.length < rule.minLen) {
        errors.push({ loc: ["body", name], msg: `String should have at least ${rule.minLen} characters`, type: "string_too_short" });
        continue;
      }
      if (rule.maxLen !== undefined && s.length > rule.maxLen) {
        errors.push({ loc: ["body", name], msg: `String should have at most ${rule.maxLen} characters`, type: "string_too_long" });
        continue;
      }
      if (rule.pattern && !rule.pattern.test(s)) {
        errors.push({ loc: ["body", name], msg: `String should match pattern '${rule.pattern.source}'`, type: "string_pattern_mismatch" });
        continue;
      }
      out[name] = s;
    }
  }
  if (errors.length) throw new HttpError(422, errors);
  return out;
}

async function readJson(req: Request): Promise<unknown> {
  try {
    return await req.json();
  } catch {
    throw new HttpError(422, [{ loc: ["body"], msg: "JSON decode error", type: "json_invalid" }]);
  }
}

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

const schemas = {
  pin: { pin: { kind: "str", required: true, maxLen: 32 } } as Schema,
  createAcct: (env: Env): Schema => ({
    holder_name: { kind: "str", required: true, minLen: 2, maxLen: 120 },
    email: { kind: "str", default: "treasury@aegis.watch", pattern: EMAIL_RE, maxLen: 254 },
    currency: { kind: "str", default: "CAD", pattern: /^(CAD|USD)$/ },
    institution_number: { kind: "str", default: env.INSTITUTION_CODE || "999", pattern: /^\d{3}$/ },
    transit_number: { kind: "str", default: env.TRANSIT_CODE || "00012", pattern: /^\d{5}$/ },
    initial_deposit_cents: { kind: "int", default: 100000, ge: 0 },
  }),
  fundAcct: {
    account_number: { kind: "str", required: true, pattern: /^\d{7,12}$/ },
    amount_cents: { kind: "int", required: true, gt: 0 },
    reason: { kind: "str", required: true, minLen: 3, maxLen: 140 },
    idempotency_key: { kind: "str", default: null, nullable: true, minLen: 8, maxLen: 100 },
  } as Schema,
  verifyAcct: {
    account_number: { kind: "str", required: true, pattern: /^\d{7,12}$/ },
    verification_token: { kind: "str", required: true, maxLen: 128 },
  } as Schema,
  hostPm: {
    account_id: { kind: "str", required: true, maxLen: 64 },
    method_type: { kind: "str", required: true, pattern: /^(EFT_MANDATE|VIRTUAL_CARD|WALLET_TOKEN|EXTERNAL_BRIDGE)$/ },
    label: { kind: "str", required: true, minLen: 1, maxLen: 80 },
    raw_identifier: { kind: "str", required: true, minLen: 4, maxLen: 256 },
  } as Schema,
  mintCard: (env: Env): Schema => ({
    account_id: { kind: "str", required: true, maxLen: 64 },
    cardholder_name: { kind: "str", required: true, minLen: 2, maxLen: 120 },
    bin_prefix: { kind: "str", default: env.SPONSOR_BIN || "499988", pattern: /^\d{6,8}$/ },
    pin: { kind: "str", required: true, pattern: /^\d{4}$/ },
    spend_limit_cents: { kind: "int", default: 1000000, gt: 0 },
  }),
  cardAction: {
    card_id: { kind: "str", required: true, maxLen: 64 },
    status: { kind: "str", required: true, pattern: /^(ACTIVE|FROZEN)$/ },
  } as Schema,
  jitAuth: {
    idempotency_key: { kind: "str", required: true, minLen: 1, maxLen: 128 },
    pan: { kind: "str", required: true, pattern: /^\d{16}$/ },
    exp_month: { kind: "str", required: true, pattern: /^\d{2}$/ },
    exp_year: { kind: "str", required: true, pattern: /^\d{2}$/ },
    cvc: { kind: "str", required: true, pattern: /^\d{3}$/ },
    pin: { kind: "str", default: null, nullable: true, pattern: /^\d{4}$/ },
    amount_cents: { kind: "int", required: true, gt: 0 },
    merchant_name: { kind: "str", default: "VISA_MC_MERCHANT", maxLen: 120 },
  } as Schema,
  railTransfer: {
    idempotency_key: { kind: "str", required: true, minLen: 1, maxLen: 128 },
    from_account_number: { kind: "str", required: true, pattern: /^\d{7,12}$/ },
    rail: { kind: "str", required: true, pattern: /^(INTERAC_ETRANSFER|BANK_EFT|ACH_US|INTERNAL_INSTANT)$/ },
    recipient: { kind: "str", required: true, minLen: 3, maxLen: 254 },
    recipient_name: { kind: "str", default: "Beneficiary", maxLen: 120 },
    // VoPay limits: Question ≤ 40, Answer ≤ 64, no commas or ampersands.
    security_question: { kind: "str", default: "Aegis Code", pattern: /^[^,&]{1,40}$/ },
    security_answer: { kind: "str", default: "Aegis2026", pattern: /^[^,&]{1,64}$/ },
    // ACH_US only: recipient is "<9-digit ABA>-<account>". Corporate names default to CCD, people to PPD.
    account_type: { kind: "str", default: "checking", pattern: /^(checking|savings)$/ },
    entry_class_code: { kind: "str", default: null, nullable: true, pattern: /^(PPD|CCD)$/ },
    amount_cents: { kind: "int", required: true, gt: 0 },
    memo: { kind: "str", default: null, nullable: true, maxLen: 140 },
  } as Schema,
};

// ───────────────────────────── auth ─────────────────────────────

async function signSession(env: Env): Promise<{ token: string; expires_at: string }> {
  const { vault } = await systemSecrets(env);
  const exp = Date.now() + SESSION_TTL_MS;
  const payload = b64url(enc.encode(JSON.stringify({ sid: randomHex(8), exp })));
  const sig = await hmacHex(vault, `ui-session.${payload}`);
  return { token: `${payload}.${sig}`, expires_at: new Date(exp).toISOString() };
}

async function verifySession(env: Env, token: string): Promise<boolean> {
  const [payload, sig] = token.split(".");
  if (!payload || !sig) return false;
  const expected = await hmacHex((await systemSecrets(env)).vault, `ui-session.${payload}`);
  if (!(await safeEqual(sig, expected))) return false;
  try {
    const { exp } = JSON.parse(new TextDecoder().decode(b64urlDecode(payload)));
    return typeof exp === "number" && exp > Date.now();
  } catch {
    return false;
  }
}

/**
 * Python parity: verify_auth (X-API-Key) — plus the UI's PIN-unlocked session bearer.
 * Accepts the GATEWAY_API_KEY Worker secret and/or the console-generated key (stored hashed in D1).
 */
async function verifyAuth(req: Request, env: Env): Promise<"api_key" | "session"> {
  const apiKey = req.headers.get("X-API-Key")?.trim();
  if (apiKey) {
    if (env.GATEWAY_API_KEY && (await safeEqual(apiKey, env.GATEWAY_API_KEY.trim()))) return "api_key";
    const stored = await storedApiKeyHash(env);
    if (stored && (await safeEqual(await sha256Hex(apiKey), stored))) return "api_key";
    throw new HttpError(401, "Unauthorized API Key");
  }
  const authz = req.headers.get("Authorization") || "";
  if (authz.startsWith("Bearer ") && (await verifySession(env, authz.slice(7).trim()))) return "session";
  throw new HttpError(401, "Unauthorized API Key");
}

/** Console-only: generate (or rotate) the API key; plaintext is returned once, only its SHA-256 is stored. */
async function rotateApiKey(env: Env): Promise<Response> {
  const key = newApiKey();
  await env.DB.prepare(
    "INSERT INTO system_config (key, value, updated_at) VALUES ('api_key_sha256', ?1, ?2) ON CONFLICT(key) DO UPDATE SET value = ?1, updated_at = ?2",
  )
    .bind(await sha256Hex(key), nowIso())
    .run();
  return json({
    api_key: key,
    header: "X-API-Key",
    notice: "Shown once. The previous console-generated key (if any) no longer works. A GATEWAY_API_KEY Worker secret, if set, stays valid.",
    env_secret_key_active: Boolean(env.GATEWAY_API_KEY),
  });
}

function clientIp(req: Request): string {
  return req.headers.get("CF-Connecting-IP") || "0.0.0.0";
}

async function uiUnlock(req: Request, env: Env): Promise<Response> {
  const body = validate(await readJson(req), schemas.pin);
  if (!env.UI_LOCK_PIN?.trim()) {
    throw new HttpError(503, { message: "UI_LOCK_PIN is not set. Add it as a Worker secret (Settings → Variables and Secrets), then reload.", attempts_remaining: UNLOCK_MAX_FAILURES });
  }
  const pinConfigured = env.UI_LOCK_PIN.trim();
  const ip = clientIp(req);
  const now = Date.now();

  const row = await env.DB.prepare("SELECT window_start, failures FROM ui_unlock_attempts WHERE ip = ?1")
    .bind(ip)
    .first<{ window_start: string; failures: number }>();
  const windowActive = row && now - Date.parse(row.window_start) < UNLOCK_WINDOW_MS;
  if (windowActive && row!.failures >= UNLOCK_MAX_FAILURES) {
    const retry = Math.ceil((Date.parse(row!.window_start) + UNLOCK_WINDOW_MS - now) / 1000);
    return new Response(JSON.stringify({ detail: "Too many failed PIN attempts. Try again later.", retry_after_seconds: retry }), {
      status: 429,
      headers: { "Content-Type": "application/json", "Retry-After": String(retry) },
    });
  }

  if (!(await safeEqual(body.pin, pinConfigured))) {
    if (windowActive) {
      await env.DB.prepare("UPDATE ui_unlock_attempts SET failures = failures + 1 WHERE ip = ?1").bind(ip).run();
    } else {
      await env.DB.prepare(
        "INSERT INTO ui_unlock_attempts (ip, window_start, failures) VALUES (?1, ?2, 1) ON CONFLICT(ip) DO UPDATE SET window_start = ?2, failures = 1",
      )
        .bind(ip, new Date(now).toISOString())
        .run();
    }
    const used = (windowActive ? row!.failures : 0) + 1;
    throw new HttpError(401, { message: "Invalid PIN", attempts_remaining: Math.max(0, UNLOCK_MAX_FAILURES - used) });
  }

  await env.DB.prepare("DELETE FROM ui_unlock_attempts WHERE ip = ?1").bind(ip).run();
  return json({ unlocked: true, ...(await signSession(env)) });
}

// ───────────────────────────── ledger core ─────────────────────────────

type Account = {
  account_id: string;
  holder_name: string;
  email: string;
  currency: string;
  institution_number: string;
  transit_number: string;
  eft_routing_number: string;
  account_number: string;
  balance_cents: number;
  status: string;
  verification_token: string;
  created_at: string;
};

function publicAccount(a: Account) {
  const { verification_token: _omit, ...rest } = a;
  return rest;
}

/** Python parity: check_fintrac_24h — ≥ $10,000 moved in/out of the account within 24h → flag. */
async function checkFintrac24h(env: Env, acctNum: string, amountCents: number): Promise<number> {
  const cutoff = new Date(Date.now() - 24 * 3600 * 1000).toISOString();
  const row = await env.DB.prepare(
    `SELECT COALESCE(SUM(amount_cents), 0) AS tot FROM ledger_transfers
     WHERE (from_account = ?1 OR to_account = ?1) AND created_at >= ?2 AND status NOT IN ('DECLINED','FAILED')`,
  )
    .bind(acctNum, cutoff)
    .first<{ tot: number }>();
  return (row?.tot ?? 0) + amountCents >= FINTRAC_THRESHOLD_CENTS ? 1 : 0;
}

type Posting = {
  transferId: string;
  idempotencyKey: string;
  fromAccountId: string;
  fromAccountNumber: string;
  toAccount: string;
  creditAccountId?: string;
  amountCents: number;
  currency: string;
  rail: string;
  externalRef: string | null;
  fintrac: number;
  memo: string | null;
  status: string;
  mode: string;
  cardId?: string | null;
};

/**
 * Atomic debit (and optional internal credit). One D1 batch = one transaction:
 * the ledger row is inserted only if the balance covers the amount, and the
 * balance moves only if that row exists. Returns false on insufficient funds.
 * Throws IdempotencyConflict if the key was already used.
 */
class IdempotencyConflict extends Error {}

async function postDebit(env: Env, p: Posting): Promise<boolean> {
  const stmts = [
    env.DB.prepare(
      `INSERT INTO ledger_transfers
        (transfer_id, idempotency_key, from_account, to_account, amount_cents, currency, rail, external_ref, fintrac_flag, memo, status, mode, card_id, created_at)
       SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14
       WHERE (SELECT balance_cents FROM accounts WHERE account_id = ?15) >= ?5`,
    ).bind(
      p.transferId, p.idempotencyKey, p.fromAccountNumber, p.toAccount, p.amountCents, p.currency, p.rail,
      p.externalRef, p.fintrac, p.memo, p.status, p.mode, p.cardId ?? null, nowIso(), p.fromAccountId,
    ),
    env.DB.prepare(
      `UPDATE accounts SET balance_cents = balance_cents - ?1
       WHERE account_id = ?2 AND EXISTS (SELECT 1 FROM ledger_transfers WHERE transfer_id = ?3)`,
    ).bind(p.amountCents, p.fromAccountId, p.transferId),
  ];
  if (p.creditAccountId) {
    stmts.push(
      env.DB.prepare(
        `UPDATE accounts SET balance_cents = balance_cents + ?1
         WHERE account_id = ?2 AND EXISTS (SELECT 1 FROM ledger_transfers WHERE transfer_id = ?3)`,
      ).bind(p.amountCents, p.creditAccountId, p.transferId),
    );
  }
  try {
    const res = await env.DB.batch(stmts);
    return (res[0].meta.changes ?? 0) > 0;
  } catch (e) {
    if (String(e).includes("UNIQUE") && String(e).includes("idempotency_key")) throw new IdempotencyConflict();
    throw e;
  }
}

async function recordDecline(env: Env, d: Omit<Posting, "status" | "fromAccountId" | "creditAccountId">): Promise<void> {
  await env.DB.prepare(
    `INSERT OR IGNORE INTO ledger_transfers
      (transfer_id, idempotency_key, from_account, to_account, amount_cents, currency, rail, external_ref, fintrac_flag, memo, status, mode, card_id, created_at)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 'DECLINED', ?11, ?12, ?13)`,
  )
    .bind(d.transferId, d.idempotencyKey, d.fromAccountNumber, d.toAccount, d.amountCents, d.currency, d.rail, d.externalRef, d.fintrac, d.memo, d.mode, d.cardId ?? null, nowIso())
    .run();
}

async function findTransferByIdem(env: Env, key: string) {
  return env.DB.prepare("SELECT * FROM ledger_transfers WHERE idempotency_key = ?1").bind(key).first<Record<string, any>>();
}

// ───────────────────────────── BaaS adapters ─────────────────────────────

function lithicBase(env: Env): string {
  const explicit = env.LITHIC_API_BASE?.trim();
  if (explicit) return explicit.replace(/\/+$/, "");
  return env.LITHIC_ENV === "sandbox" ? "https://sandbox.lithic.com" : "https://api.lithic.com";
}

/** Lithic REST call. Auth is the bare API key in `Authorization` (no "Bearer"). */
async function lithicCall(env: Env, method: string, path: string, body?: unknown): Promise<{ status: number; data: any; text: string }> {
  const key = env.LITHIC_API_KEY?.trim();
  if (!key) throw new HttpError(503, "Lithic is not configured (LITHIC_API_KEY)");
  let r: Response;
  try {
    r = await fetch(`${lithicBase(env)}${path}`, {
      method,
      headers: { Authorization: key, "Content-Type": "application/json", Accept: "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: AbortSignal.timeout(20_000),
    });
  } catch (e) {
    throw new HttpError(502, { message: `Lithic did not answer (${e instanceof Error ? e.name : "network error"})` });
  }
  const text = await r.text();
  let data: any = {};
  try {
    data = JSON.parse(text);
  } catch {
    /* non-JSON error body */
  }
  return { status: r.status, data, text };
}

/** Python parity: baas_mint_card — Lithic when LITHIC_API_KEY is set. */
async function baasMintCard(env: Env, holderName: string, limitCents: number) {
  if (!env.LITHIC_API_KEY?.trim()) return { mode: "AEGIS_PROGRAM_CORE", simulated: true, token: `baas_card_${randomHex(6)}` } as const;
  const { status, data: d, text } = await lithicCall(env, "POST", "/v1/cards", {
    type: "VIRTUAL",
    memo: holderName,
    spend_limit: limitCents,
    spend_limit_duration: "FOREVER",
    state: "OPEN",
  });
  if (status < 200 || status >= 300 || !d.token) {
    throw new HttpError(502, { message: "Lithic card creation failed", provider_status: status, provider_error: d?.message ?? d?.debugging_request_id ?? text.slice(0, 300) });
  }
  return {
    mode: "LIVE_LITHIC_SPONSOR",
    simulated: false,
    token: String(d.token),
    pan: d.pan ? String(d.pan) : undefined,
    cvc: d.cvv ? String(d.cvv) : undefined,
    exp_m: d.exp_month ? String(d.exp_month).padStart(2, "0") : undefined,
    exp_y: d.exp_year ? String(d.exp_year).slice(-2) : undefined,
    last4: d.last_four ? String(d.last_four) : undefined,
  } as const;
}

/** Freeze / unfreeze a live Lithic card: PAUSED declines (reversible), OPEN re-enables. */
async function lithicSetCardState(env: Env, cardToken: string, state: "OPEN" | "PAUSED"): Promise<void> {
  const { status, data, text } = await lithicCall(env, "PATCH", `/v1/cards/${encodeURIComponent(cardToken)}`, { state });
  if (status < 200 || status >= 300) {
    throw new HttpError(502, { message: `Lithic refused to set the card ${state}`, provider_status: status, provider_error: data?.message ?? text.slice(0, 300) });
  }
}

/**
 * VoPay host. VoPay issues the production host with your account, so it must be
 * set explicitly (VOPAY_API_BASE). The sandbox host is documented and is used
 * when VOPAY_ENV=sandbox and no base is given. We never guess a production host.
 */
function vopayBase(env: Env): string | null {
  const explicit = env.VOPAY_API_BASE?.trim();
  if (explicit) return explicit.replace(/\/+$/, "").replace(/\/api\/v2$/, "");
  if (env.VOPAY_ENV === "sandbox") return "https://earthnode-dev.vopay.com";
  return null;
}

function vopayHasKeys(env: Env): boolean {
  return Boolean(env.VOPAY_API_KEY?.trim() && env.VOPAY_ACCOUNT_ID?.trim() && env.VOPAY_SHARED_SECRET?.trim());
}

/** Live only when all three credentials AND a host are present. */
function vopayConfigured(env: Env): boolean {
  return vopayHasKeys(env) && vopayBase(env) !== null;
}

/** The provider may or may not have acted (timeout, 5xx, unreadable reply): never reverse the debit on this. */
class ProviderUncertain extends Error {}

/** Signed VoPay API v2 call: form-encoded POST with AccountID, Key, Signature = sha1(apiKey + sharedSecret + UTC date). */
async function vopaySigned(env: Env, endpoint: string, fields: Record<string, string | undefined>, method: "POST" | "GET" = "POST"): Promise<{ status: number; data: any; text: string }> {
  const base = vopayBase(env);
  if (!vopayHasKeys(env) || !base) throw new HttpError(503, "VoPay is not configured (needs VOPAY_ACCOUNT_ID, VOPAY_API_KEY, VOPAY_SHARED_SECRET and VOPAY_API_BASE)");
  const apiKey = env.VOPAY_API_KEY!.trim();
  const signature = await sha1Hex(apiKey + env.VOPAY_SHARED_SECRET!.trim() + new Date().toISOString().slice(0, 10));
  const form = new URLSearchParams({ AccountID: env.VOPAY_ACCOUNT_ID!.trim(), Key: apiKey, Signature: signature });
  for (const [k, v] of Object.entries(fields)) if (v !== undefined && v !== "") form.set(k, v);

  let r: Response;
  try {
    r =
      method === "GET"
        ? await fetch(`${base}/api/v2/${endpoint}?${form.toString()}`, { method: "GET", headers: { Accept: "application/json" }, signal: AbortSignal.timeout(20_000) })
        : await fetch(`${base}/api/v2/${endpoint}`, {
            method: "POST",
            headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json" },
            body: form.toString(),
            signal: AbortSignal.timeout(20_000),
          });
  } catch (e) {
    throw new ProviderUncertain(`VoPay did not answer (${e instanceof Error ? e.name : "network error"})`);
  }
  const text = await r.text();
  let data: any = null;
  try {
    data = JSON.parse(text);
  } catch {
    /* non-JSON */
  }
  return { status: r.status, data, text };
}

/** Signed VoPay call that moves money: anything but a clean TransactionID reply is either a refusal or "unknown". */
async function vopayPost(env: Env, endpoint: string, fields: Record<string, string | undefined>): Promise<any> {
  const { status, data: d, text } = await vopaySigned(env, endpoint, fields);
  if (status >= 500) throw new ProviderUncertain(`VoPay returned HTTP ${status}`);
  if (status >= 400 || (d && (d.Success === false || d.Success === "false"))) {
    throw new HttpError(502, { message: `VoPay refused ${endpoint}`, provider_status: status, provider_error: d?.ErrorMessage ?? text.slice(0, 300) });
  }
  if (!d || d.TransactionID === undefined || d.TransactionID === null) throw new ProviderUncertain("VoPay reply had no TransactionID");
  return d;
}

/** Python parity: baas_send_interac — VoPay interac/bulk-payout (sends money; recipient answers the security question). */
async function vopaySendInterac(
  env: Env,
  args: { name: string; email: string; amountCents: number; question: string; answer: string; reference: string; idempotencyKey: string },
): Promise<{ ref: string; status: string }> {
  const d = await vopayPost(env, "interac/bulk-payout", {
    Amount: (args.amountCents / 100).toFixed(2),
    Currency: "CAD",
    RecipientName: args.name,
    EmailAddress: args.email,
    Question: args.question,
    Answer: args.answer,
    ClientReferenceNumber: args.reference.slice(0, 50),
    IdempotencyKey: args.idempotencyKey,
  });
  return { ref: String(d.TransactionID), status: String(d.TransactionStatus ?? "requested") };
}

const COMPANY_WORDS = /\b(inc|incorporated|ltd|limited|corp|corporation|co|llc|llp|society|association|assoc|foundation|trust|holdings|enterprises|ventures|group|bank|credit union)\b\.?/i;

/** VoPay EFT payout to a Canadian bank account (institution + transit + account) from the VoPay balance. */
async function vopayEftWithdraw(
  env: Env,
  args: { name: string; institution: string; transit: string; account: string; amountCents: number; reference: string; idempotencyKey: string; memo: string | null },
): Promise<{ ref: string; status: string }> {
  const parts = args.name.trim().split(/\s+/);
  const person = parts.length >= 2 && !COMPANY_WORDS.test(args.name);
  const d = await vopayPost(env, "eft/withdraw", {
    Amount: (args.amountCents / 100).toFixed(2),
    Currency: "CAD",
    ClientReferenceNumber: args.reference.slice(0, 50),
    IdempotencyKey: args.idempotencyKey,
    FirstName: person ? parts[0] : undefined,
    LastName: person ? parts.slice(1).join(" ") : undefined,
    CompanyName: person ? undefined : args.name.trim(),
    FinancialInstitutionNumber: args.institution,
    BranchTransitNumber: args.transit,
    AccountNumber: args.account,
    Notes: args.memo?.slice(0, 200),
  });
  return { ref: String(d.TransactionID), status: String(d.TransactionStatus ?? "requested") };
}

/**
 * Column (US bank). Auth is HTTP Basic with an empty username and the API key as the
 * password. Keys starting "test_" are sandbox, "live_" production; both use the same host.
 * ACH here is USD-only and credit-only (we push money out of the Column bank account).
 */
function columnBase(env: Env): string {
  return (env.COLUMN_API_BASE?.trim() || "https://api.column.com").replace(/\/+$/, "");
}

function columnHasKey(env: Env): boolean {
  return Boolean(env.COLUMN_API_KEY?.trim());
}

/** Live only when the API key AND the Column bank account to pay from are both set. */
function columnConfigured(env: Env): boolean {
  return columnHasKey(env) && Boolean(env.COLUMN_BANK_ACCOUNT_ID?.trim());
}

/**
 * True when ledger balances can cause real money to move: a live bank rail (Column ACH, VoPay), or
 * Lithic purchases decided by this ledger (API key + ASA secret). While true, balances must be backed by
 * real funds, so opening balances are refused and balances come only from the console's Fund account action.
 */
function liveMoneyActive(env: Env): boolean {
  return columnConfigured(env) || vopayConfigured(env) || Boolean(env.LITHIC_API_KEY?.trim() && env.LITHIC_ASA_SECRET?.trim());
}

function columnEnvName(env: Env): "sandbox" | "production" {
  return env.COLUMN_API_KEY?.trim().startsWith("test_") ? "sandbox" : "production";
}

/** ABA routing-number checksum (3-7-1 weights). */
function abaValid(rtn: string): boolean {
  if (!/^\d{9}$/.test(rtn)) return false;
  const d = rtn.split("").map(Number);
  return (3 * (d[0] + d[3] + d[6]) + 7 * (d[1] + d[4] + d[7]) + (d[2] + d[5] + d[8])) % 10 === 0;
}

function parseAchRecipient(r: string): { routing: string; account: string } | null {
  const m = r.trim().match(/^(\d{9})[-\s](\d{4,17})$/);
  return m && abaValid(m[1]) ? { routing: m[1], account: m[2] } : null;
}

/**
 * Column ACH credit with an inline counterparty (one request, so one idempotency key covers the
 * whole thing and no orphan counterparties are left behind). Idempotency is the `Idempotency-Key`
 * header. Timeouts, 408 and 5xx are "unknown outcome"; any other 4xx is a clean refusal.
 */
async function columnAchCredit(
  env: Env,
  args: { name: string; routing: string; account: string; accountType: string; entryClass: string; amountCents: number; description: string; idempotencyKey: string },
): Promise<{ ref: string; status: string }> {
  const auth = btoa(`:${env.COLUMN_API_KEY!.trim()}`);
  let r: Response;
  try {
    r = await fetch(`${columnBase(env)}/transfers/ach`, {
      method: "POST",
      headers: { Authorization: `Basic ${auth}`, "Content-Type": "application/json", Accept: "application/json", "Idempotency-Key": args.idempotencyKey },
      body: JSON.stringify({
        bank_account_id: env.COLUMN_BANK_ACCOUNT_ID!.trim(),
        amount: args.amountCents,
        currency_code: "USD",
        type: "CREDIT",
        entry_class_code: args.entryClass,
        description: args.description.slice(0, 100),
        counterparty: {
          name: args.name.slice(0, 127),
          routing_number: args.routing,
          routing_number_type: "aba",
          account_number: args.account,
          account_type: args.accountType,
        },
      }),
      signal: AbortSignal.timeout(20_000),
    });
  } catch (e) {
    throw new ProviderUncertain(`Column did not answer (${e instanceof Error ? e.name : "network error"})`);
  }
  const text = await r.text();
  let d: any = null;
  try {
    d = JSON.parse(text);
  } catch {
    /* non-JSON */
  }
  if (r.status === 408 || r.status >= 500) throw new ProviderUncertain(`Column returned HTTP ${r.status}`);
  if (r.status >= 400) {
    throw new HttpError(502, { message: "Column refused the ACH transfer", provider_status: r.status, provider_code: d?.code, provider_error: d?.message ?? text.slice(0, 300) });
  }
  if (!d || typeof d.id !== "string") throw new ProviderUncertain("Column reply had no transfer id");
  if (d.status === "CANCELED") throw new HttpError(502, { message: "Column canceled the ACH transfer", provider_status: r.status, provider_error: d.status });
  return { ref: d.id, status: String(d.status ?? "INITIATED") };
}

// ───────────────────────────── handlers: accounts ─────────────────────────────

async function createAccount(req: Request, env: Env): Promise<Response> {
  const raw = await readJson(req);
  const b = validate(raw, schemas.createAcct(env));
  if (liveMoneyActive(env)) {
    const asked = (raw as any)?.initial_deposit_cents;
    if (asked !== undefined && asked !== null && Number(asked) > 0) {
      throw new HttpError(422, { message: "Opening balances are disabled while a live rail is on: a balance here could spend real money that was never deposited. Open the account without one, then add funds from the console (Accounts → Fund account).", funding_locked: true });
    }
    b.initial_deposit_cents = 0;
  }
  const accountId = `acct_${randomHex(6)}`;
  const verificationToken = `vt_${randomHex(12)}`;
  const createdAt = nowIso();
  const routing = `0${b.institution_number}${b.transit_number}`; // Canadian EFT routing: 0 + III + TTTTT

  for (let attempt = 0; attempt < 5; attempt++) {
    const accountNumber = randomDigits(7);
    const stmts = [
      env.DB.prepare(
        `INSERT INTO accounts (account_id, holder_name, email, currency, institution_number, transit_number, eft_routing_number, account_number, balance_cents, status, verification_token, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'UNVERIFIED', ?10, ?11)`,
      ).bind(accountId, b.holder_name, b.email, b.currency, b.institution_number, b.transit_number, routing, accountNumber, b.initial_deposit_cents, verificationToken, createdAt),
    ];
    if (b.initial_deposit_cents > 0) {
      stmts.push(
        env.DB.prepare(
          `INSERT INTO ledger_transfers (transfer_id, idempotency_key, from_account, to_account, amount_cents, currency, rail, external_ref, fintrac_flag, memo, status, mode, created_at)
           VALUES (?1, ?2, 'OPENING_BALANCE', ?3, ?4, ?5, 'BOOK_ENTRY', NULL, ?6, 'Opening balance', 'SETTLED', 'BOOK_ENTRY_UNFUNDED', ?7)`,
        ).bind(`tr_${randomHex(8)}`, `open_${accountId}`, accountNumber, b.initial_deposit_cents, b.currency, b.initial_deposit_cents >= FINTRAC_THRESHOLD_CENTS ? 1 : 0, createdAt),
      );
    }
    try {
      await env.DB.batch(stmts);
    } catch (e) {
      if (String(e).includes("account_number")) continue; // collision → retry with a new number
      throw e;
    }
    const acct = await env.DB.prepare("SELECT * FROM accounts WHERE account_id = ?1").bind(accountId).first<Account>();
    return json(
      {
        ...publicAccount(acct!),
        verification_token: verificationToken,
        opening_balance_note: b.initial_deposit_cents > 0 ? "Opening balance is an unfunded book entry on this ledger (mode BOOK_ENTRY_UNFUNDED)." : undefined,
      },
      201,
    );
  }
  throw new HttpError(500, "Could not allocate a unique account number");
}

/**
 * Console-only. The only way to raise a balance once live rails are on: an explicit, reasoned, logged
 * ledger entry (mode OPERATOR_FUNDING) that an operator makes after real money has actually arrived.
 */
async function fundAccount(req: Request, env: Env): Promise<Response> {
  const b = validate(await readJson(req), schemas.fundAcct);
  const acct = await env.DB.prepare("SELECT * FROM accounts WHERE account_number = ?1").bind(b.account_number).first<Account>();
  if (!acct) throw new HttpError(404, "Account not found");
  const key = `fund:${b.idempotency_key ?? randomHex(12)}`;
  const transferId = `tr_${randomHex(8)}`;
  try {
    await env.DB.batch([
      env.DB.prepare(
        `INSERT INTO ledger_transfers (transfer_id, idempotency_key, from_account, to_account, amount_cents, currency, rail, external_ref, fintrac_flag, memo, status, mode, created_at)
         VALUES (?1, ?2, 'OPERATOR_FUNDING', ?3, ?4, ?5, 'OPERATOR_FUND', NULL, ?6, ?7, 'SETTLED', 'OPERATOR_FUNDING', ?8)`,
      ).bind(transferId, key, acct.account_number, b.amount_cents, acct.currency, b.amount_cents >= FINTRAC_THRESHOLD_CENTS ? 1 : 0, b.reason, nowIso()),
      env.DB.prepare("UPDATE accounts SET balance_cents = balance_cents + ?1 WHERE account_id = ?2").bind(b.amount_cents, acct.account_id),
    ]);
  } catch (e) {
    if (String(e).includes("UNIQUE") && String(e).includes("idempotency_key")) {
      const prior = await findTransferByIdem(env, key);
      return json({ deduplicated: true, transfer_id: prior?.transfer_id ?? null });
    }
    throw e;
  }
  const after = await env.DB.prepare("SELECT balance_cents FROM accounts WHERE account_id = ?1").bind(acct.account_id).first<{ balance_cents: number }>();
  return json({ transfer_id: transferId, account_number: acct.account_number, amount_cents: b.amount_cents, currency: acct.currency, balance_cents: after?.balance_cents ?? null, mode: "OPERATOR_FUNDING", reason: b.reason }, 201);
}

async function verifyAccount(req: Request, env: Env): Promise<Response> {
  const b = validate(await readJson(req), schemas.verifyAcct);
  const acct = await env.DB.prepare("SELECT * FROM accounts WHERE account_number = ?1").bind(b.account_number).first<Account>();
  if (!acct) throw new HttpError(404, "Account not found");
  if (acct.status === "VERIFIED") return json({ ...publicAccount(acct), already_verified: true });
  if (!(await safeEqual(b.verification_token, acct.verification_token))) throw new HttpError(403, "Invalid verification token");
  await env.DB.prepare("UPDATE accounts SET status = 'VERIFIED' WHERE account_id = ?1").bind(acct.account_id).run();
  return json({ ...publicAccount({ ...acct, status: "VERIFIED" }) });
}

async function listAccounts(env: Env): Promise<Response> {
  const { results } = await env.DB.prepare("SELECT * FROM accounts ORDER BY created_at DESC LIMIT 500").all<Account>();
  return json({ data: results.map(publicAccount), count: results.length });
}

async function getAccount(env: Env, id: string): Promise<Response> {
  const acct = await env.DB.prepare("SELECT * FROM accounts WHERE account_id = ?1 OR account_number = ?1").bind(id).first<Account>();
  if (!acct) throw new HttpError(404, "Account not found");
  const [cards, pms, transfers] = await Promise.all([
    env.DB.prepare(`SELECT ${CARD_COLS} FROM issued_cards WHERE account_id = ?1 ORDER BY created_at DESC`).bind(acct.account_id).all(),
    env.DB.prepare(`SELECT ${PM_COLS} FROM payment_methods WHERE account_id = ?1 ORDER BY created_at DESC`).bind(acct.account_id).all(),
    env.DB.prepare("SELECT * FROM ledger_transfers WHERE from_account = ?1 OR to_account = ?1 ORDER BY created_at DESC LIMIT 100").bind(acct.account_number).all(),
  ]);
  return json({ ...publicAccount(acct), cards: cards.results, payment_methods: pms.results, transfers: transfers.results });
}

// ───────────────────────────── handlers: payment methods ─────────────────────────────

const PM_COLS = "pm_id, account_id, method_type, label, last4, status, created_at";

async function hostPaymentMethod(req: Request, env: Env): Promise<Response> {
  const b = validate(await readJson(req), schemas.hostPm);
  const acct = await env.DB.prepare("SELECT account_id FROM accounts WHERE account_id = ?1").bind(b.account_id).first();
  if (!acct) throw new HttpError(404, "Account not found");
  const pmId = `pm_${randomHex(8)}`;
  const createdAt = nowIso();
  await env.DB.prepare(
    `INSERT INTO payment_methods (pm_id, account_id, method_type, label, last4, token_hash, status, created_at)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'ACTIVE', ?7)`,
  )
    .bind(pmId, b.account_id, b.method_type, b.label, b.raw_identifier.slice(-4), await hashVal(env, b.raw_identifier), createdAt)
    .run();
  return json({ pm_id: pmId, account_id: b.account_id, method_type: b.method_type, label: b.label, last4: b.raw_identifier.slice(-4), status: "ACTIVE", created_at: createdAt }, 201);
}

async function listPaymentMethods(env: Env, url: URL): Promise<Response> {
  const acct = url.searchParams.get("account_id");
  const stmt = acct
    ? env.DB.prepare(`SELECT ${PM_COLS} FROM payment_methods WHERE account_id = ?1 ORDER BY created_at DESC`).bind(acct)
    : env.DB.prepare(`SELECT ${PM_COLS} FROM payment_methods ORDER BY created_at DESC LIMIT 500`);
  const { results } = await stmt.all();
  return json({ data: results, count: results.length });
}

// ───────────────────────────── handlers: cards ─────────────────────────────

const CARD_COLS =
  "card_id, account_id, external_card_token, card_mode, cardholder_name, bin_prefix, pan_masked, last4, exp_month, exp_year, spend_limit_cents, status, created_at";

async function mintCard(req: Request, env: Env): Promise<Response> {
  const b = validate(await readJson(req), schemas.mintCard(env));
  const acct = await env.DB.prepare("SELECT * FROM accounts WHERE account_id = ?1").bind(b.account_id).first<Account>();
  if (!acct) throw new HttpError(404, "Account not found");
  if (acct.status !== "VERIFIED") throw new HttpError(409, "Account must be VERIFIED before issuing cards");

  const baas = await baasMintCard(env, b.cardholder_name, b.spend_limit_cents);
  const now = new Date();
  const cardId = `card_${randomHex(8)}`;

  let pan: string | undefined;
  let cvc: string | undefined;
  let expM: string;
  let expY: string;
  let last4: string;
  if (baas.simulated) {
    pan = generateLuhn(b.bin_prefix, 16);
    cvc = randomDigits(3);
    expM = String(now.getUTCMonth() + 1).padStart(2, "0");
    expY = String((now.getUTCFullYear() + 3) % 100).padStart(2, "0");
    last4 = pan.slice(-4);
  } else {
    pan = baas.pan;
    cvc = baas.cvc;
    expM = baas.exp_m ?? "00";
    expY = baas.exp_y ?? "00";
    last4 = baas.last4 ?? pan?.slice(-4) ?? "0000";
  }
  const binShown = pan ? pan.slice(0, 6) : b.bin_prefix.slice(0, 6);
  const panMasked = `${binShown}******${last4}`;
  const panHash = await hashVal(env, pan ?? `lithic:${baas.token}`);
  const cvcHash = await hashVal(env, `cvc:${cardId}:${cvc ?? "external"}`);
  const pinHash = await hashVal(env, `pin:${cardId}:${b.pin}`);
  const createdAt = nowIso();

  await env.DB.prepare(
    `INSERT INTO issued_cards (card_id, account_id, external_card_token, card_mode, cardholder_name, bin_prefix, pan_masked, pan_hash, last4, exp_month, exp_year, cvc_hash, pin_hash, spend_limit_cents, status, created_at)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, 'ACTIVE', ?15)`,
  )
    .bind(cardId, b.account_id, baas.token, baas.mode, b.cardholder_name, binShown, panMasked, panHash, last4, expM, expY, cvcHash, pinHash, b.spend_limit_cents, createdAt)
    .run();

  return json(
    {
      card_id: cardId,
      account_id: b.account_id,
      mode: baas.mode,
      simulated: baas.simulated,
      network_note: baas.simulated
        ? "SIMULATED card: Luhn-valid number on this ledger only. It is not registered with any card network and authorizes only via /v1/auth/jit."
        : "Issued by Lithic.",
      external_card_token: baas.token,
      cardholder_name: b.cardholder_name,
      pan: pan ?? null,
      cvc: cvc ?? null,
      exp_month: expM,
      exp_year: expY,
      pan_masked: panMasked,
      last4,
      spend_limit_cents: b.spend_limit_cents,
      status: "ACTIVE",
      created_at: createdAt,
      sensitive_data_notice: "PAN and CVC are returned once and stored only as HMAC hashes.",
    },
    201,
  );
}

async function setCardStatus(req: Request, env: Env): Promise<Response> {
  const b = validate(await readJson(req), schemas.cardAction);
  const existing = await env.DB.prepare("SELECT card_mode, external_card_token FROM issued_cards WHERE card_id = ?1").bind(b.card_id).first<{ card_mode: string; external_card_token: string | null }>();
  if (!existing) throw new HttpError(404, "Card not found");
  // A live Lithic card is only really frozen once Lithic says so: sync first, and leave the ledger untouched if Lithic refuses.
  const live = existing.card_mode === "LIVE_LITHIC_SPONSOR" && Boolean(existing.external_card_token);
  if (live) await lithicSetCardState(env, existing.external_card_token!, b.status === "FROZEN" ? "PAUSED" : "OPEN");
  await env.DB.prepare("UPDATE issued_cards SET status = ?1 WHERE card_id = ?2").bind(b.status, b.card_id).run();
  const card = await env.DB.prepare(`SELECT ${CARD_COLS} FROM issued_cards WHERE card_id = ?1`).bind(b.card_id).first();
  return json({ ...card, provider_synced: live ? "LITHIC" : null });
}

async function listCards(env: Env, url: URL): Promise<Response> {
  const acct = url.searchParams.get("account_id");
  const stmt = acct
    ? env.DB.prepare(`SELECT ${CARD_COLS} FROM issued_cards WHERE account_id = ?1 ORDER BY created_at DESC`).bind(acct)
    : env.DB.prepare(`SELECT ${CARD_COLS} FROM issued_cards ORDER BY created_at DESC LIMIT 500`);
  const { results } = await stmt.all();
  return json({ data: results, count: results.length });
}

// ───────────────────────────── handlers: JIT card authorization ─────────────────────────────

async function jitAuthorize(req: Request, env: Env): Promise<Response> {
  const b = validate(await readJson(req), schemas.jitAuth);

  const prior = await findTransferByIdem(env, b.idempotency_key);
  if (prior) return json({ deduplicated: true, approved: prior.status === "APPROVED", transfer: prior }, prior.status === "APPROVED" ? 200 : 402);

  const transferId = `tr_${randomHex(8)}`;
  const base = {
    transferId,
    idempotencyKey: b.idempotency_key,
    toAccount: `MERCHANT:${b.merchant_name}`,
    amountCents: b.amount_cents,
    rail: "CARD_JIT",
    externalRef: null,
    memo: b.merchant_name,
    mode: "INTERNAL_LEDGER_AUTH",
  };
  const decline = async (reason: string, ctx: { fromAccountNumber?: string; currency?: string; cardId?: string | null } = {}) => {
    await recordDecline(env, {
      ...base,
      fromAccountNumber: ctx.fromAccountNumber ?? "UNKNOWN",
      currency: ctx.currency ?? "CAD",
      fintrac: 0,
      memo: `${b.merchant_name} — ${reason}`,
      cardId: ctx.cardId ?? null,
    });
    return json({ approved: false, decline_reason: reason, transfer_id: transferId, amount_cents: b.amount_cents }, 402);
  };

  if (!luhnValid(b.pan)) return decline("INVALID_PAN");
  const card = await env.DB.prepare("SELECT * FROM issued_cards WHERE pan_hash = ?1").bind(await hashVal(env, b.pan)).first<Record<string, any>>();
  if (!card) return decline("CARD_NOT_FOUND");
  const acct = await env.DB.prepare("SELECT * FROM accounts WHERE account_id = ?1").bind(card.account_id).first<Account>();
  if (!acct) return decline("ACCOUNT_NOT_FOUND", { cardId: card.card_id });
  const ctx = { fromAccountNumber: acct.account_number, currency: acct.currency, cardId: card.card_id as string };

  if (card.status !== "ACTIVE") return decline(card.status === "FROZEN" ? "CARD_FROZEN" : "CARD_INACTIVE", ctx);
  if (b.exp_month !== card.exp_month || b.exp_year !== card.exp_year) return decline("EXPIRY_MISMATCH", ctx);
  const now = new Date();
  const curYY = now.getUTCFullYear() % 100;
  const curMM = now.getUTCMonth() + 1;
  if (Number(card.exp_year) < curYY || (Number(card.exp_year) === curYY && Number(card.exp_month) < curMM)) return decline("CARD_EXPIRED", ctx);
  if (!(await safeEqual(await hashVal(env, `cvc:${card.card_id}:${b.cvc}`), card.cvc_hash))) return decline("CVC_MISMATCH", ctx);
  if (b.pin !== null && !(await safeEqual(await hashVal(env, `pin:${card.card_id}:${b.pin}`), card.pin_hash))) return decline("PIN_MISMATCH", ctx);

  const spent = await env.DB.prepare("SELECT COALESCE(SUM(amount_cents), 0) AS tot FROM ledger_transfers WHERE card_id = ?1 AND status = 'APPROVED'")
    .bind(card.card_id)
    .first<{ tot: number }>();
  if ((spent?.tot ?? 0) + b.amount_cents > card.spend_limit_cents) return decline("SPEND_LIMIT_EXCEEDED", ctx);

  const fintrac = await checkFintrac24h(env, acct.account_number, b.amount_cents);
  let ok: boolean;
  try {
    ok = await postDebit(env, {
      ...base,
      fromAccountId: acct.account_id,
      fromAccountNumber: acct.account_number,
      currency: acct.currency,
      fintrac,
      status: "APPROVED",
      cardId: card.card_id,
    });
  } catch (e) {
    if (e instanceof IdempotencyConflict) {
      const t = await findTransferByIdem(env, b.idempotency_key);
      return json({ deduplicated: true, approved: t?.status === "APPROVED", transfer: t }, t?.status === "APPROVED" ? 200 : 402);
    }
    throw e;
  }
  if (!ok) return decline("INSUFFICIENT_FUNDS", ctx);

  const bal = await env.DB.prepare("SELECT balance_cents FROM accounts WHERE account_id = ?1").bind(acct.account_id).first<{ balance_cents: number }>();
  return json({
    approved: true,
    auth_code: randomDigits(6),
    transfer_id: transferId,
    card_id: card.card_id,
    account_number: acct.account_number,
    amount_cents: b.amount_cents,
    currency: acct.currency,
    merchant_name: b.merchant_name,
    available_balance_cents: bal?.balance_cents ?? null,
    fintrac_flag: fintrac,
    mode: "INTERNAL_LEDGER_AUTH",
    network_note: "Authorization decided on this ledger. It is not a Visa/Mastercard network authorization.",
  });
}

// ───────────────────────────── handlers: rail transfers ─────────────────────────────

function parseEftRecipient(r: string): { institution: string; transit: string; account: string } | null {
  // Accepts III-TTTTT-AAAAAAA, 0IIITTTTT-AAAAAAA, or IIITTTTTAAAAAAA…
  const digits = r.replace(/[\s-]/g, "");
  let m = r.match(/^(\d{3})-(\d{5})-(\d{7,12})$/);
  if (m) return { institution: m[1], transit: m[2], account: m[3] };
  m = r.match(/^0(\d{3})(\d{5})-(\d{7,12})$/);
  if (m) return { institution: m[1], transit: m[2], account: m[3] };
  m = digits.match(/^(\d{3})(\d{5})(\d{7,12})$/);
  if (m) return { institution: m[1], transit: m[2], account: m[3] };
  return null;
}

async function railTransfer(req: Request, env: Env): Promise<Response> {
  const b = validate(await readJson(req), schemas.railTransfer);

  const prior = await findTransferByIdem(env, b.idempotency_key);
  if (prior) return json({ deduplicated: true, transfer: prior });

  const from = await env.DB.prepare("SELECT * FROM accounts WHERE account_number = ?1").bind(b.from_account_number).first<Account>();
  if (!from) throw new HttpError(404, "Source account not found");
  if (from.status !== "VERIFIED") throw new HttpError(409, "Source account must be VERIFIED");
  if (from.balance_cents < b.amount_cents) throw new HttpError(402, { message: "Insufficient funds", available_balance_cents: from.balance_cents });

  const transferId = `tr_${randomHex(8)}`;
  const fintrac = await checkFintrac24h(env, from.account_number, b.amount_cents);
  const common = {
    transferId,
    idempotencyKey: b.idempotency_key,
    fromAccountId: from.account_id,
    fromAccountNumber: from.account_number,
    amountCents: b.amount_cents,
    currency: from.currency,
    rail: b.rail,
    fintrac,
    memo: b.memo,
  };

  const run = async (p: Posting) => {
    try {
      const ok = await postDebit(env, p);
      if (!ok) throw new HttpError(402, "Insufficient funds");
    } catch (e) {
      if (e instanceof IdempotencyConflict) return "dup" as const;
      throw e;
    }
    return "ok" as const;
  };
  const dupResponse = async () => json({ deduplicated: true, transfer: await findTransferByIdem(env, b.idempotency_key) });

  /**
   * Live provider rail (VoPay or Column): reserve the funds first (PENDING), call the provider, then
   *  • success            → TRANSMITTED (accepted by the provider; EFT/ACH can still be returned later)
   *  • explicit refusal   → FAILED and the debit is reversed
   *  • outcome unknown    → stays PENDING and funds stay held (never reversed on a guess)
   */
  const liveRail = async (o: { provider: "VoPay" | "Column"; toAccount: string; mode: string; recipient: string; send: () => Promise<{ ref: string; status: string }> }) => {
    if ((await run({ ...common, toAccount: o.toAccount, externalRef: null, status: "PENDING", mode: o.mode })) === "dup") return dupResponse();
    try {
      const res = await o.send();
      await env.DB.prepare("UPDATE ledger_transfers SET status = 'TRANSMITTED', external_ref = ?1 WHERE transfer_id = ?2").bind(res.ref, transferId).run();
      return json({ transfer_id: transferId, status: "TRANSMITTED", provider_status: res.status, rail: b.rail, mode: o.mode, simulated: false, ref: res.ref, recipient: o.recipient, amount_cents: b.amount_cents, currency: from.currency, fintrac_flag: fintrac }, 201);
    } catch (e) {
      if (e instanceof ProviderUncertain) {
        return json(
          {
            transfer_id: transferId,
            status: "PENDING",
            rail: b.rail,
            mode: o.mode,
            simulated: false,
            funds_held: true,
            detail: `${e.message}. ${o.provider} may or may not have processed this transfer, so the funds stay held and nothing was reversed. Check the ${o.provider} dashboard for reference ${transferId} before retrying, and do not resend under a new idempotency key.`,
          },
          202,
        );
      }
      await env.DB.batch([
        env.DB.prepare("UPDATE ledger_transfers SET status = 'FAILED' WHERE transfer_id = ?1").bind(transferId),
        env.DB.prepare("UPDATE accounts SET balance_cents = balance_cents + ?1 WHERE account_id = ?2").bind(b.amount_cents, from.account_id),
      ]);
      throw e;
    }
  };

  // ── INTERNAL_INSTANT: book transfer between two accounts on this ledger
  if (b.rail === "INTERNAL_INSTANT") {
    const to = await env.DB.prepare("SELECT * FROM accounts WHERE account_number = ?1").bind(b.recipient).first<Account>();
    if (!to) throw new HttpError(404, "Recipient account not found (INTERNAL_INSTANT expects a ledger account number)");
    if (to.account_id === from.account_id) throw new HttpError(422, "Cannot transfer to the same account");
    if (to.currency !== from.currency) throw new HttpError(422, `Currency mismatch: ${from.currency} → ${to.currency}`);
    if ((await run({ ...common, toAccount: to.account_number, creditAccountId: to.account_id, externalRef: null, status: "SETTLED", mode: "INTERNAL_LEDGER" })) === "dup") return dupResponse();
    return json({ transfer_id: transferId, status: "SETTLED", rail: b.rail, mode: "INTERNAL_LEDGER", simulated: false, to_account: to.account_number, amount_cents: b.amount_cents, currency: from.currency, fintrac_flag: fintrac }, 201);
  }

  // ── INTERAC_ETRANSFER: recipient is an email address; CAD only
  if (b.rail === "INTERAC_ETRANSFER") {
    if (!EMAIL_RE.test(b.recipient)) throw new HttpError(422, "INTERAC_ETRANSFER recipient must be an email address");
    if (from.currency !== "CAD") throw new HttpError(422, "Interac e-Transfer requires a CAD account");

    if (!vopayConfigured(env)) {
      const ref = `int_${randomHex(6)}`;
      if ((await run({ ...common, toAccount: `INTERAC:${b.recipient}`, externalRef: ref, status: "SIMULATED", mode: "AEGIS_INTERAC_BRIDGE" })) === "dup") return dupResponse();
      return json({ transfer_id: transferId, status: "SIMULATED", rail: b.rail, mode: "AEGIS_INTERAC_BRIDGE", simulated: true, ref, recipient: b.recipient, amount_cents: b.amount_cents, currency: "CAD", fintrac_flag: fintrac, note: "SIMULATED: VoPay is not configured, so no Interac e-Transfer was sent. The ledger was debited for testing." }, 201);
    }

    return liveRail({
      provider: "VoPay",
      toAccount: `INTERAC:${b.recipient}`,
      mode: "LIVE_VOPAY_INTERAC",
      recipient: b.recipient,
      send: () =>
        vopaySendInterac(env, {
          name: b.recipient_name,
          email: b.recipient,
          amountCents: b.amount_cents,
          question: b.security_question,
          answer: b.security_answer,
          reference: transferId,
          idempotencyKey: b.idempotency_key,
        }),
    });
  }

  // ── ACH_US: recipient is "<ABA>-<account>"; USD credit pushed from the Column bank account
  if (b.rail === "ACH_US") {
    if (from.currency !== "USD") throw new HttpError(422, "ACH_US requires a USD account");
    if (!/^[\x20-\x7e]{1,255}$/.test(b.idempotency_key)) throw new HttpError(422, "ACH_US idempotency_key must be printable ASCII (Column rejects anything else)");
    const ach = parseAchRecipient(b.recipient);
    if (!ach) throw new HttpError(422, "ACH_US recipient must be <9-digit ABA routing>-<account> with a valid ABA checksum (e.g. 021000021-123456789)");
    const toAccount = `ACH:${ach.routing}-${ach.account}`;

    if (!columnConfigured(env)) {
      const ref = `ach_${randomHex(6)}`;
      if ((await run({ ...common, toAccount, externalRef: ref, status: "SIMULATED", mode: "AEGIS_ACH_BRIDGE" })) === "dup") return dupResponse();
      return json({ transfer_id: transferId, status: "SIMULATED", rail: b.rail, mode: "AEGIS_ACH_BRIDGE", simulated: true, ref, recipient: toAccount, amount_cents: b.amount_cents, currency: "USD", fintrac_flag: fintrac, note: "SIMULATED: Column is not configured, so no ACH was sent. The ledger was debited for testing." }, 201);
    }

    const person = b.recipient_name.trim().split(/\s+/).length >= 2 && !COMPANY_WORDS.test(b.recipient_name);
    return liveRail({
      provider: "Column",
      toAccount,
      mode: "LIVE_COLUMN_ACH",
      recipient: toAccount,
      send: () =>
        columnAchCredit(env, {
          name: b.recipient_name,
          routing: ach.routing,
          account: ach.account,
          accountType: b.account_type,
          entryClass: b.entry_class_code ?? (person ? "PPD" : "CCD"),
          amountCents: b.amount_cents,
          description: b.memo ? `${transferId} ${b.memo}` : transferId,
          idempotencyKey: b.idempotency_key,
        }),
    });
  }

  // ── BANK_EFT: recipient is institution-transit-account
  const eft = parseEftRecipient(b.recipient);
  if (!eft) throw new HttpError(422, "BANK_EFT recipient must be III-TTTTT-AAAAAAA (institution-transit-account)");
  const internal = await env.DB.prepare("SELECT * FROM accounts WHERE institution_number = ?1 AND transit_number = ?2 AND account_number = ?3")
    .bind(eft.institution, eft.transit, eft.account)
    .first<Account>();
  if (internal) {
    if (internal.account_id === from.account_id) throw new HttpError(422, "Cannot transfer to the same account");
    if (internal.currency !== from.currency) throw new HttpError(422, `Currency mismatch: ${from.currency} → ${internal.currency}`);
    if ((await run({ ...common, toAccount: internal.account_number, creditAccountId: internal.account_id, externalRef: null, status: "SETTLED", mode: "INTERNAL_LEDGER" })) === "dup") return dupResponse();
    return json({ transfer_id: transferId, status: "SETTLED", rail: b.rail, mode: "INTERNAL_LEDGER", simulated: false, note: "Recipient is on this ledger; settled as a book transfer.", to_account: internal.account_number, amount_cents: b.amount_cents, currency: from.currency, fintrac_flag: fintrac }, 201);
  }
  const toAccount = `EFT:${eft.institution}-${eft.transit}-${eft.account}`;

  if (vopayConfigured(env)) {
    if (from.currency !== "CAD") throw new HttpError(422, "VoPay EFT pays out in CAD only");
    return liveRail({
      provider: "VoPay",
      toAccount,
      mode: "LIVE_VOPAY_EFT",
      recipient: toAccount,
      send: () =>
        vopayEftWithdraw(env, {
          name: b.recipient_name,
          institution: eft.institution,
          transit: eft.transit,
          account: eft.account,
          amountCents: b.amount_cents,
          reference: transferId,
          idempotencyKey: b.idempotency_key,
          memo: b.memo,
        }),
    });
  }

  const ref = `eft_${randomHex(6)}`;
  if ((await run({ ...common, toAccount, externalRef: ref, status: "SIMULATED", mode: "AEGIS_EFT_BRIDGE" })) === "dup") return dupResponse();
  return json({ transfer_id: transferId, status: "SIMULATED", rail: b.rail, mode: "AEGIS_EFT_BRIDGE", simulated: true, ref, recipient: toAccount, amount_cents: b.amount_cents, currency: from.currency, fintrac_flag: fintrac, note: "SIMULATED: VoPay is not configured, so no EFT was sent. The ledger was debited for testing." }, 201);
}

async function listTransfers(env: Env, url: URL): Promise<Response> {
  const acct = url.searchParams.get("account_number");
  const limit = Math.min(Math.max(Number(url.searchParams.get("limit")) || 200, 1), 1000);
  const stmt = acct
    ? env.DB.prepare("SELECT * FROM ledger_transfers WHERE from_account = ?1 OR to_account = ?1 ORDER BY created_at DESC LIMIT ?2").bind(acct, limit)
    : env.DB.prepare("SELECT * FROM ledger_transfers ORDER BY created_at DESC LIMIT ?1").bind(limit);
  const { results } = await stmt.all();
  return json({ data: results, count: results.length });
}

const CSV_COLS = ["transfer_id", "idempotency_key", "created_at", "from_account", "to_account", "amount_cents", "currency", "rail", "status", "mode", "external_ref", "fintrac_flag", "card_id", "memo"];

function csvCell(v: unknown): string {
  if (v === null || v === undefined) return "";
  let s = String(v);
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`; // spreadsheet formula-injection guard
  return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

async function exportLedgerCsv(env: Env, url: URL): Promise<Response> {
  const fintracOnly = url.searchParams.get("fintrac") === "1";
  const { results } = await env.DB.prepare(
    `SELECT * FROM ledger_transfers ${fintracOnly ? "WHERE fintrac_flag = 1" : ""} ORDER BY created_at ASC`,
  ).all<Record<string, unknown>>();
  const lines = [CSV_COLS.join(","), ...results.map((r) => CSV_COLS.map((c) => csvCell(r[c])).join(","))];
  const stamp = new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-");
  return new Response(lines.join("\r\n") + "\r\n", {
    headers: {
      "Content-Type": "text/csv; charset=utf-8",
      "Content-Disposition": `attachment; filename="tidal-ledger-${fintracOnly ? "fintrac-" : ""}${stamp}.csv"`,
      "Cache-Control": "no-store",
    },
  });
}

// ───────────────────────────── console-managed provider credentials ─────────────────────────────
//
// Operators can paste provider credentials into the console (Providers tab) instead of using
// `wrangler secret put`. They are stored AES-GCM encrypted in D1 (key derived from the vault key),
// never returned by the API, and used only when the same name is NOT set as a Worker secret/variable.

type ProviderField = { provider: "column" | "lithic" | "vopay"; label: string; secret: boolean; check: (v: string) => string | null; choices?: string[] };

const NO_SPACE = (min: number) => (v: string) => (/^\S+$/.test(v) && v.length >= min && v.length <= 512 ? null : `must be ${min}–512 characters with no spaces`);
const ENV_CHOICE = (v: string) => (v === "production" || v === "sandbox" ? null : "must be production or sandbox");
const WHSEC = (v: string) => {
  if (!/^whsec_[A-Za-z0-9+/]+={0,2}$/.test(v) || v.length < 20) return "must look like whsec_… (base64)";
  try {
    atob(v.slice(6));
    return null;
  } catch {
    return "is not valid base64 after whsec_";
  }
};

const PROVIDER_FIELDS: Record<string, ProviderField> = {
  COLUMN_API_KEY: { provider: "column", label: "API key (test_… sandbox or live_… production)", secret: true, check: (v) => (/^(test|live)_\S{8,}$/.test(v) ? null : "must start with test_ or live_") },
  COLUMN_BANK_ACCOUNT_ID: { provider: "column", label: "Bank account to send from (bacc_…)", secret: false, check: NO_SPACE(3) },
  COLUMN_WEBHOOK_SECRET: { provider: "column", label: "Webhook signing secret", secret: true, check: NO_SPACE(8) },
  LITHIC_API_KEY: { provider: "lithic", label: "API key", secret: true, check: NO_SPACE(8) },
  LITHIC_ENV: { provider: "lithic", label: "Environment (blank = production)", secret: false, choices: ["production", "sandbox"], check: ENV_CHOICE },
  LITHIC_ASA_SECRET: { provider: "lithic", label: "ASA HMAC secret (whsec_…)", secret: true, check: WHSEC },
  LITHIC_WEBHOOK_SECRET: { provider: "lithic", label: "Event subscription secret (whsec_…)", secret: true, check: WHSEC },
  VOPAY_ACCOUNT_ID: { provider: "vopay", label: "Account ID", secret: false, check: NO_SPACE(1) },
  VOPAY_API_KEY: { provider: "vopay", label: "API key", secret: true, check: NO_SPACE(3) },
  VOPAY_SHARED_SECRET: { provider: "vopay", label: "Shared secret", secret: true, check: NO_SPACE(3) },
  VOPAY_ENV: { provider: "vopay", label: "Environment (sandbox = VoPay's test server when no host is set)", secret: false, choices: ["production", "sandbox"], check: ENV_CHOICE },
  VOPAY_API_BASE: {
    provider: "vopay",
    label: "API host VoPay issued (https://….vopay.com)",
    secret: false,
    check: (v) => {
      try {
        const u = new URL(v);
        return u.protocol === "https:" && /(^|\.)vopay\.com$/i.test(u.hostname) ? null : "must be an https://….vopay.com host (use a Worker variable for anything else)";
      } catch {
        return "must be a URL";
      }
    },
  },
};

async function providerCryptoKey(env: Env): Promise<CryptoKey> {
  const { vault } = await systemSecrets(env);
  return crypto.subtle.importKey("raw", await crypto.subtle.digest("SHA-256", enc.encode(`tidal-provider-config.v1:${vault}`)), "AES-GCM", false, ["encrypt", "decrypt"]);
}

async function sealProviderValue(env: Env, name: string, value: string): Promise<string> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: enc.encode(name) }, await providerCryptoKey(env), enc.encode(value)));
  return `v1.${b64url(iv)}.${b64url(ct)}`;
}

async function openProviderValue(env: Env, name: string, sealed: string): Promise<string | null> {
  const [v, iv, ct] = sealed.split(".");
  if (v !== "v1" || !iv || !ct) return null;
  try {
    const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: b64urlDecode(iv), additionalData: enc.encode(name) }, await providerCryptoKey(env), b64urlDecode(ct));
    return new TextDecoder().decode(pt);
  } catch {
    return null; // vault key changed or row tampered: treat as not set
  }
}

let providerCache: { at: number; vals: Record<string, string> } | null = null;

async function storedProviderValues(env: Env): Promise<Record<string, string>> {
  if (providerCache && Date.now() - providerCache.at < 10_000) return providerCache.vals;
  const vals: Record<string, string> = {};
  try {
    const { results } = await env.DB.prepare("SELECT key, value FROM system_config WHERE key LIKE 'provider:%'").all<{ key: string; value: string }>();
    for (const r of results) {
      const name = r.key.slice("provider:".length);
      if (!PROVIDER_FIELDS[name]) continue;
      const v = await openProviderValue(env, name, r.value);
      if (v) vals[name] = v;
    }
  } catch (e) {
    console.error("provider config unreadable", e instanceof Error ? e.message : String(e));
  }
  providerCache = { at: Date.now(), vals };
  return vals;
}

/** Worker secrets/variables win; console-stored credentials fill only the names that are not set there. */
async function effectiveEnv(env: Env): Promise<Env> {
  const stored = await storedProviderValues(env);
  const extra: Record<string, string> = {};
  for (const [k, v] of Object.entries(stored)) if (!String((env as any)[k] ?? "").trim()) extra[k] = v;
  return Object.keys(extra).length ? ({ ...env, ...extra } as Env) : env;
}

function maskTail(v: string): string {
  return v.length > 8 ? `••••${v.slice(-4)}` : "••••";
}

/** Console-only. Lists each credential's source — never its value. */
async function listProviders(raw: Env): Promise<Response> {
  const stored = await storedProviderValues(raw);
  return json({
    fields: Object.entries(PROVIDER_FIELDS).map(([name, f]) => {
      const fromWorker = String((raw as any)[name] ?? "").trim() !== "";
      const v = stored[name];
      return {
        name,
        provider: f.provider,
        label: f.label,
        secret: f.secret,
        choices: f.choices ?? null,
        source: fromWorker ? "worker" : v ? "console" : null,
        hint: !fromWorker && v ? (f.secret ? maskTail(v) : v) : null,
        console_value_shadowed: fromWorker && Boolean(v),
      };
    }),
  });
}

/** Console-only. Body: { values: { NAME: "value", … } }. Blank values are skipped; all-or-nothing validation. */
async function saveProviders(req: Request, raw: Env): Promise<Response> {
  const b = (await readJson(req)) as any;
  const values = b?.values;
  if (!values || typeof values !== "object" || Array.isArray(values)) throw new HttpError(422, "Body must be { values: { NAME: value } }");
  const clean: Record<string, string> = {};
  const problems: Record<string, string> = {};
  for (const [name, v] of Object.entries(values)) {
    const f = PROVIDER_FIELDS[name];
    if (!f) {
      problems[name] = "not a configurable credential";
      continue;
    }
    if (typeof v !== "string") {
      problems[name] = "must be a string";
      continue;
    }
    const t = v.trim();
    if (t === "") continue;
    const why = f.check(t);
    if (why) problems[name] = why;
    else clean[name] = t;
  }
  if (Object.keys(problems).length) throw new HttpError(422, { message: "Some values were rejected; nothing was saved", problems });
  const now = nowIso();
  const stmts: D1PreparedStatement[] = [];
  for (const [name, v] of Object.entries(clean)) {
    stmts.push(
      raw.DB.prepare("INSERT INTO system_config (key, value, updated_at) VALUES (?1, ?2, ?3) ON CONFLICT(key) DO UPDATE SET value = ?2, updated_at = ?3").bind(`provider:${name}`, await sealProviderValue(raw, name, v), now),
    );
  }
  if (stmts.length) await raw.DB.batch(stmts);
  providerCache = null;
  const shadowed = Object.keys(clean).filter((n) => String((raw as any)[n] ?? "").trim() !== "");
  return json({ saved: Object.keys(clean), shadowed_by_worker_secret: shadowed, notice: shadowed.length ? "Names set as Worker secrets/variables keep using those; the console value is stored but ignored." : undefined });
}

async function clearProviders(req: Request, raw: Env): Promise<Response> {
  const b = (await readJson(req)) as any;
  const names: unknown = b?.names ?? (b?.name ? [b.name] : null);
  if (!Array.isArray(names) || !names.length || names.some((n) => typeof n !== "string" || !PROVIDER_FIELDS[n])) throw new HttpError(422, "Body must be { names: [credential names] }");
  await raw.DB.batch((names as string[]).map((n) => raw.DB.prepare("DELETE FROM system_config WHERE key = ?1").bind(`provider:${n}`)));
  providerCache = null;
  return json({ cleared: names });
}

// ───────────────────────────── connection tests ─────────────────────────────
//
// Read-only: one authenticated GET per provider so "does my key work?" has a real answer before any money
// moves. Console-only. Results carry a state and a plain-English detail, never a credential.

type ConnState = "connected" | "rejected" | "error" | "offline" | "not_configured";
type ConnResult = { provider: "column" | "lithic" | "vopay"; state: ConnState; environment: "sandbox" | "production" | null; detail: string; live_rail: boolean };

async function readOnlyCall(url: string, init: RequestInit): Promise<{ status: number; data: any } | null> {
  try {
    const r = await fetch(url, { ...init, signal: AbortSignal.timeout(8_000) });
    const text = await r.text();
    let data: any = {};
    try {
      data = JSON.parse(text);
    } catch {
      /* non-JSON */
    }
    return { status: r.status, data };
  } catch {
    return null;
  }
}

const offline = (provider: ConnResult["provider"], environment: ConnResult["environment"], live_rail: boolean): ConnResult => ({ provider, state: "offline", environment, live_rail, detail: "No answer within 8 seconds. Check the provider's status page, then test again." });

async function testColumn(env: Env): Promise<ConnResult> {
  const live_rail = columnConfigured(env);
  if (!columnHasKey(env)) return { provider: "column", state: "not_configured", environment: null, live_rail, detail: "Paste the Column API key (test_… for the sandbox) to switch ACH on." };
  const environment = columnEnvName(env);
  const bank = env.COLUMN_BANK_ACCOUNT_ID?.trim();
  const url = bank ? `${columnBase(env)}/bank-accounts/${encodeURIComponent(bank)}` : `${columnBase(env)}/bank-accounts?limit=1`;
  const r = await readOnlyCall(url, { headers: { Authorization: `Basic ${btoa(`:${env.COLUMN_API_KEY!.trim()}`)}`, Accept: "application/json" } });
  if (!r) return offline("column", environment, live_rail);
  if (r.status === 401 || r.status === 403)
    return { provider: "column", state: "rejected", environment, live_rail, detail: `Column rejected this key (${r.status}). Check it was copied whole, and that a Custom key includes ACH.` };
  if (r.status === 404 && bank)
    return { provider: "column", state: "error", environment, live_rail, detail: `The key works, but Column has no bank account ${bank} for it. Sandbox and live keys see different accounts.` };
  if (r.status >= 200 && r.status < 300)
    return {
      provider: "column",
      state: "connected",
      environment,
      live_rail,
      detail: bank ? `Key accepted and bank account ${bank} found. ACH is switched on (${environment}).` : "Key accepted. Add the Column bank account ID (bacc_…) to switch ACH on.",
    };
  return { provider: "column", state: "error", environment, live_rail, detail: `Column answered HTTP ${r.status}${r.data?.message ? `: ${String(r.data.message).slice(0, 160)}` : ""}.` };
}

async function testLithic(env: Env): Promise<ConnResult> {
  const live_rail = Boolean(env.LITHIC_API_KEY?.trim() && env.LITHIC_ASA_SECRET?.trim());
  if (!env.LITHIC_API_KEY?.trim()) return { provider: "lithic", state: "not_configured", environment: null, live_rail, detail: "Paste the Lithic API key to switch card issuing on. A free sandbox key works: set Environment to sandbox." };
  const environment: ConnResult["environment"] = lithicBase(env).includes("sandbox") ? "sandbox" : "production";
  const r = await readOnlyCall(`${lithicBase(env)}/v1/cards?page_size=1`, { headers: { Authorization: env.LITHIC_API_KEY.trim(), Accept: "application/json" } });
  if (!r) return offline("lithic", environment, live_rail);
  if (r.status === 401 || r.status === 403)
    return {
      provider: "lithic",
      state: "rejected",
      environment,
      live_rail,
      detail: `Lithic rejected this key (${r.status}) on the ${environment} server.${environment === "production" ? " If it is a sandbox key, set Environment to sandbox." : " If it is a production key, set Environment to production."}`,
    };
  if (r.status >= 200 && r.status < 300)
    return {
      provider: "lithic",
      state: "connected",
      environment,
      live_rail,
      detail: `Key accepted on the ${environment} server. Cards: ${env.LITHIC_ASA_SECRET ? "issue, freeze and approve/decline purchases." : "issue and freeze. Add the ASA secret to let this ledger decide purchases."}`,
    };
  return { provider: "lithic", state: "error", environment, live_rail, detail: `Lithic answered HTTP ${r.status}${r.data?.message ? `: ${String(r.data.message).slice(0, 160)}` : ""}.` };
}

async function testVopay(env: Env): Promise<ConnResult> {
  const live_rail = vopayConfigured(env);
  const base = vopayBase(env);
  const environment: ConnResult["environment"] = base ? (base.includes("earthnode-dev") ? "sandbox" : "production") : null;
  if (!vopayHasKeys(env)) return { provider: "vopay", state: "not_configured", environment: null, live_rail, detail: "Needs the Account ID, API key and shared secret VoPay issues once it approves your account." };
  if (!base) return { provider: "vopay", state: "not_configured", environment: null, live_rail, detail: "Keys are saved, but there is no host: paste the https://….vopay.com host VoPay gave you, or set Environment to sandbox." };
  try {
    let res = await vopaySigned(env, "account/balance", {}, "GET");
    if (res.status === 404 || res.status === 405) res = await vopaySigned(env, "account/balance", {}, "POST");
    const ok = res.status >= 200 && res.status < 300 && res.data && res.data.Success !== false && res.data.Success !== "false";
    if (ok) return { provider: "vopay", state: "connected", environment, live_rail, detail: `Credentials accepted by ${environment} VoPay. Interac e-Transfer and CAD EFT are switched on.` };
    const why = String(res.data?.ErrorMessage ?? res.text ?? "").slice(0, 200);
    if (res.status === 401 || res.status === 403 || /signature|invalid|key|account/i.test(why))
      return { provider: "vopay", state: "rejected", environment, live_rail, detail: `VoPay rejected these credentials${why ? `: ${why}` : ` (${res.status})`}.` };
    return { provider: "vopay", state: "error", environment, live_rail, detail: `VoPay answered HTTP ${res.status}${why ? `: ${why}` : ""}.` };
  } catch (e) {
    if (e instanceof ProviderUncertain) return offline("vopay", environment, live_rail);
    throw e;
  }
}

async function testProviders(req: Request, env: Env): Promise<Response> {
  const b = ((await req.json().catch(() => ({}))) ?? {}) as any;
  const all = { column: testColumn, lithic: testLithic, vopay: testVopay } as const;
  const wanted = b.provider === undefined ? (Object.keys(all) as (keyof typeof all)[]) : [b.provider as keyof typeof all];
  if (wanted.some((w) => !(w in all))) throw new HttpError(422, "provider must be column, lithic or vopay");
  const results = await Promise.all(wanted.map((w) => all[w](env)));
  return json({ checked_at: nowIso(), results });
}

// ───────────────────────────── provider webhooks ─────────────────────────────
//
// These endpoints sit outside /v1 (no X-API-Key): each one is authenticated by the provider's own
// HMAC signature and stays disabled (503) until its secret is configured.

/** Standard Webhooks signature (used by Lithic): HMAC-SHA256 over "<webhook-id>.<webhook-timestamp>.<raw body>", base64, key = base64(secret minus "whsec_"). */
async function verifyStandardWebhook(secret: string, req: Request, raw: string): Promise<boolean> {
  const id = req.headers.get("webhook-id");
  const ts = req.headers.get("webhook-timestamp");
  const sigHeader = req.headers.get("webhook-signature");
  if (!id || !ts || !sigHeader) return false;
  const t = Number(ts);
  if (!Number.isFinite(t) || Math.abs(Date.now() / 1000 - t) > 300) return false;
  let keyBytes: Uint8Array;
  try {
    keyBytes = Uint8Array.from(atob(secret.trim().replace(/^whsec_/, "")), (c) => c.charCodeAt(0));
  } catch {
    return false;
  }
  const key = await crypto.subtle.importKey("raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode(`${id}.${ts}.${raw}`)));
  let bin = "";
  for (const b of mac) bin += String.fromCharCode(b);
  const expected = btoa(bin);
  let ok = false;
  for (const part of sigHeader.split(" ")) {
    const [version, sig] = part.split(",");
    if (version === "v1" && sig && (await safeEqual(sig, expected))) ok = true; // no early exit: constant work per entry
  }
  return ok;
}

async function signedBody(req: Request, secret: string | undefined, what: string): Promise<string> {
  if (!secret?.trim()) throw new HttpError(503, `${what} is not enabled (its signing secret is not set)`);
  const raw = await req.text();
  if (!(await verifyStandardWebhook(secret, req, raw))) throw new HttpError(401, "Invalid webhook signature");
  return raw;
}

function parseJsonBody(raw: string): any {
  try {
    const d = JSON.parse(raw);
    if (d && typeof d === "object") return d;
  } catch {
    /* fall through */
  }
  throw new HttpError(400, "Body must be a JSON object");
}

/**
 * Give a held / posted amount back to the source account and move the ledger row to `newStatus`,
 * in one D1 batch guarded by the row's current status — so a replayed webhook cannot credit twice.
 */
async function releaseTransfer(env: Env, t: { transfer_id: string; from_account: string; amount_cents: number }, fromStatuses: string[], newStatus: string): Promise<boolean> {
  const acct = await env.DB.prepare("SELECT account_id FROM accounts WHERE account_number = ?1").bind(t.from_account).first<{ account_id: string }>();
  if (!acct) return false;
  const inA = fromStatuses.map((_, i) => `?${i + 4}`).join(",");
  const inB = fromStatuses.map((_, i) => `?${i + 3}`).join(",");
  const res = await env.DB.batch([
    env.DB.prepare(
      `UPDATE accounts SET balance_cents = balance_cents + ?1
       WHERE account_id = ?2 AND EXISTS (SELECT 1 FROM ledger_transfers WHERE transfer_id = ?3 AND status IN (${inA}))`,
    ).bind(t.amount_cents, acct.account_id, t.transfer_id, ...fromStatuses),
    env.DB.prepare(`UPDATE ledger_transfers SET status = ?1 WHERE transfer_id = ?2 AND status IN (${inB})`).bind(newStatus, t.transfer_id, ...fromStatuses),
  ]);
  return (res[1].meta.changes ?? 0) > 0;
}

/** ASA decline codes Lithic understands (anything but APPROVED / CHALLENGE declines). */
const ASA_RESULT: Record<string, string> = {
  CARD_NOT_FOUND: "SUSPECTED_FRAUD",
  ACCOUNT_NOT_FOUND: "CARD_PAUSED",
  ACCOUNT_NOT_VERIFIED: "CARD_PAUSED",
  CARD_FROZEN: "CARD_PAUSED",
  CARD_INACTIVE: "CARD_PAUSED",
  CURRENCY_MISMATCH: "UNAUTHORIZED_MERCHANT",
  SPEND_LIMIT_EXCEEDED: "VELOCITY_EXCEEDED",
  INSUFFICIENT_FUNDS: "INSUFFICIENT_FUNDS",
};

/**
 * Lithic Authorization Stream Access: Lithic POSTs every card authorization here and we answer
 * { "result": "APPROVED" | <decline code> } within its 6 s limit. The ledger is the authority: an
 * approval debits the account atomically. Only cards Tidal issued are ever approved.
 */
async function lithicAsa(req: Request, env: Env): Promise<Response> {
  const body = parseJsonBody(await signedBody(req, env.LITHIC_ASA_SECRET, "Lithic ASA decisioning"));
  const a = body.authorization && typeof body.authorization === "object" ? body.authorization : body;
  const token = String(a.token ?? "");
  const cardToken = String(a.card?.token ?? "");
  if (!token || !cardToken) throw new HttpError(400, "Authorization is missing token or card.token");
  const answer = (result: string, extra: Record<string, unknown> = {}) => json({ result, token, ...extra });

  const card = await env.DB.prepare("SELECT * FROM issued_cards WHERE external_card_token = ?1 AND card_mode = 'LIVE_LITHIC_SPONSOR'").bind(cardToken).first<Record<string, any>>();
  if (!card) return answer(ASA_RESULT.CARD_NOT_FOUND); // not ours: never approve (and leave no ledger trace for other programs' cards)

  const kind = String(a.status ?? "AUTHORIZATION");
  const merchant = String(a.merchant?.descriptor ?? "LITHIC_MERCHANT").slice(0, 120);
  const cardholder = a.amounts?.cardholder;
  const amount = Math.round(Number(a.amounts?.hold?.amount ?? cardholder?.amount ?? a.amount ?? 0));
  const currency = String(cardholder?.currency ?? "USD");
  const idem = `lithic-asa:${token}:${a.created ?? ""}:${amount}`;

  const prior = await findTransferByIdem(env, idem);
  if (prior) {
    if (prior.status === "APPROVED" || prior.status === "REVERSED") return answer("APPROVED");
    const why = String(prior.memo ?? "").split(" — ").pop() ?? "";
    return answer(ASA_RESULT[why] ?? "INSUFFICIENT_FUNDS");
  }

  const acct = await env.DB.prepare("SELECT * FROM accounts WHERE account_id = ?1").bind(card.account_id).first<Account>();
  const base = { transferId: `tr_${randomHex(8)}`, idempotencyKey: idem, toAccount: `MERCHANT:${merchant}`, amountCents: amount, rail: "CARD_LITHIC", externalRef: token, mode: "LIVE_LITHIC_ASA" };
  const decline = async (reason: string) => {
    await recordDecline(env, { ...base, fromAccountNumber: acct?.account_number ?? "UNKNOWN", currency: acct?.currency ?? currency, fintrac: 0, memo: `${merchant} — ${reason}`, cardId: card.card_id });
    return answer(ASA_RESULT[reason] ?? "INSUFFICIENT_FUNDS");
  };

  if (!acct) return decline("ACCOUNT_NOT_FOUND");
  if (acct.status !== "VERIFIED") return decline("ACCOUNT_NOT_VERIFIED");
  if (card.status !== "ACTIVE") return decline(card.status === "FROZEN" ? "CARD_FROZEN" : "CARD_INACTIVE");

  // Refund authorizations and balance checks move no money here.
  if (kind === "BALANCE_INQUIRY") return answer("APPROVED", { balance: { amount: acct.balance_cents, available: acct.balance_cents } });
  if (kind === "CREDIT_AUTHORIZATION" || kind === "FINANCIAL_CREDIT_AUTHORIZATION") return answer("APPROVED");

  if (!Number.isFinite(amount) || amount < 0) throw new HttpError(400, "Authorization amount is invalid");
  if (amount === 0) return answer("APPROVED"); // card-verification checks move no money
  if (currency !== acct.currency) return decline("CURRENCY_MISMATCH");
  const spent = await env.DB.prepare("SELECT COALESCE(SUM(amount_cents), 0) AS tot FROM ledger_transfers WHERE card_id = ?1 AND status = 'APPROVED'").bind(card.card_id).first<{ tot: number }>();
  if ((spent?.tot ?? 0) + amount > card.spend_limit_cents) return decline("SPEND_LIMIT_EXCEEDED");

  const fintrac = await checkFintrac24h(env, acct.account_number, amount);
  let ok: boolean;
  try {
    ok = await postDebit(env, { ...base, fromAccountId: acct.account_id, fromAccountNumber: acct.account_number, currency: acct.currency, fintrac, memo: merchant, status: "APPROVED", cardId: card.card_id });
  } catch (e) {
    if (e instanceof IdempotencyConflict) return answer(["APPROVED", "REVERSED"].includes(String((await findTransferByIdem(env, idem))?.status)) ? "APPROVED" : "INSUFFICIENT_FUNDS");
    throw e;
  }
  return ok ? answer("APPROVED") : decline("INSUFFICIENT_FUNDS");
}

/**
 * Lithic event webhook (card_transaction.updated). When a transaction we approved is voided or its
 * authorization expires, give the held funds back. Settlement-amount differences and refunds are
 * not reconciled here.
 */
async function lithicEvents(req: Request, env: Env): Promise<Response> {
  const body = parseJsonBody(await signedBody(req, env.LITHIC_WEBHOOK_SECRET, "Lithic event webhooks"));
  const type = String(body.event_type ?? "");
  const token = String(body.token ?? "");
  const status = String(body.status ?? "");
  if (type !== "card_transaction.updated" || !token || (status !== "VOIDED" && status !== "EXPIRED")) return json({ received: true, ignored: type || "unknown", status });
  const { results } = await env.DB.prepare("SELECT transfer_id, from_account, amount_cents FROM ledger_transfers WHERE external_ref = ?1 AND mode = 'LIVE_LITHIC_ASA' AND status = 'APPROVED'")
    .bind(token)
    .all<{ transfer_id: string; from_account: string; amount_cents: number }>();
  let released = 0;
  for (const t of results) if (await releaseTransfer(env, t, ["APPROVED"], "REVERSED")) released++;
  return json({ received: true, transaction_status: status, released });
}

/** Column webhook: ACH status changes. Signature is HMAC-SHA256 of the raw body in the `Column-Signature` header. */
async function columnWebhook(req: Request, env: Env): Promise<Response> {
  const secret = env.COLUMN_WEBHOOK_SECRET?.trim();
  if (!secret) throw new HttpError(503, "Column webhooks are not enabled (COLUMN_WEBHOOK_SECRET is not set)");
  const raw = await req.text();
  const sig = (req.headers.get("Column-Signature") ?? "").trim();
  const hexSig = await hmacHex(secret, raw);
  const b64Sig = btoa(hexSig.match(/../g)!.map((h) => String.fromCharCode(parseInt(h, 16))).join(""));
  if (!sig || !((await safeEqual(sig.toLowerCase(), hexSig)) || (await safeEqual(sig, b64Sig)))) throw new HttpError(401, "Invalid webhook signature");

  const ev = parseJsonBody(raw);
  const type = String(ev.type ?? "");
  const d = ev.data && typeof ev.data === "object" ? ev.data : {};
  if (!type.startsWith("ach.outgoing_transfer.") || typeof d.id !== "string") return json({ received: true, ignored: type || "unknown" });

  // Match by Column's transfer id, or by our idempotency key (which we sent) for transfers whose first reply never arrived.
  let t = await env.DB.prepare("SELECT * FROM ledger_transfers WHERE external_ref = ?1 AND mode = 'LIVE_COLUMN_ACH'").bind(d.id).first<Record<string, any>>();
  if (!t && typeof d.idempotency_key === "string") {
    t = await env.DB.prepare("SELECT * FROM ledger_transfers WHERE idempotency_key = ?1 AND mode = 'LIVE_COLUMN_ACH'").bind(d.idempotency_key).first<Record<string, any>>();
  }
  if (!t) return json({ received: true, ignored: "unknown transfer" });

  let action = "none";
  if (t.status === "PENDING") {
    // The earlier call had an unknown outcome; Column now confirms it exists.
    await env.DB.prepare("UPDATE ledger_transfers SET status = 'TRANSMITTED', external_ref = ?1 WHERE transfer_id = ?2 AND status = 'PENDING'").bind(d.id, t.transfer_id).run();
    t.status = "TRANSMITTED";
    action = "confirmed";
  }
  const sub = type.slice("ach.outgoing_transfer.".length);
  if (sub === "completed") {
    const r = await env.DB.prepare("UPDATE ledger_transfers SET status = 'SETTLED' WHERE transfer_id = ?1 AND status = 'TRANSMITTED'").bind(t.transfer_id).run();
    if (r.meta.changes) action = "settled";
  } else if (sub === "returned" || sub === "canceled") {
    if (await releaseTransfer(env, t as { transfer_id: string; from_account: string; amount_cents: number }, ["TRANSMITTED", "SETTLED"], sub === "returned" ? "RETURNED" : "CANCELED")) action = `${sub}: funds returned to the account`;
  }
  return json({ received: true, type, transfer_id: t.transfer_id, action });
}

// ───────────────────────────── health ─────────────────────────────

async function health(env: Env): Promise<Response> {
  const [counts, ledger] = await Promise.all([
    env.DB.prepare(
      `SELECT (SELECT COUNT(*) FROM accounts) AS accounts,
              (SELECT COUNT(*) FROM accounts WHERE status = 'VERIFIED') AS verified_accounts,
              (SELECT COUNT(*) FROM issued_cards) AS cards,
              (SELECT COUNT(*) FROM payment_methods) AS payment_methods,
              (SELECT COUNT(*) FROM ledger_transfers) AS transfers,
              (SELECT COUNT(*) FROM ledger_transfers WHERE fintrac_flag = 1) AS fintrac_flags,
              (SELECT COALESCE(SUM(balance_cents),0) FROM accounts WHERE currency = 'CAD') AS cad_book_cents,
              (SELECT COALESCE(SUM(balance_cents),0) FROM accounts WHERE currency = 'USD') AS usd_book_cents,
              (SELECT COALESCE(SUM(a.balance_cents),0) FROM accounts a
                 WHERE EXISTS (SELECT 1 FROM ledger_transfers l WHERE l.to_account = a.account_number AND l.mode = 'BOOK_ENTRY_UNFUNDED')) AS unfunded_opening_cents`,
    ).first(),
    env.DB.prepare("SELECT 1 AS ok").first(),
  ]);
  const vopay = vopayConfigured(env);
  const column = columnConfigured(env);
  const vopayHint = vopayHasKeys(env) && !vopay ? { hint: "VoPay keys are set but VOPAY_API_BASE is missing. Set the host VoPay gave you (or VOPAY_ENV=sandbox for the test server)." } : {};
  return json({
    status: ledger ? "ok" : "degraded",
    service: APP_TITLE,
    project: "tidal",
    version: APP_VERSION,
    runtime: "cloudflare-workers+d1",
    time: nowIso(),
    config: {
      sponsor_bin: env.SPONSOR_BIN,
      institution_code: env.INSTITUTION_CODE,
      transit_code: env.TRANSIT_CODE,
      api_key_configured: Boolean(env.GATEWAY_API_KEY) || Boolean(await storedApiKeyHash(env)),
      ui_pin_configured: Boolean(env.UI_LOCK_PIN),
      funding_locked: liveMoneyActive(env),
      // Balance still held by accounts that were opened with an unfunded book-entry deposit. Once a live rail is on,
      // that money can be sent for real, so the console warns about it.
      unfunded_opening_cents: (counts as any)?.unfunded_opening_cents ?? 0,
    },
    rails: {
      card_issuing: env.LITHIC_API_KEY
        ? { mode: "LIVE_LITHIC_SPONSOR", env: env.LITHIC_ENV ?? "production", simulated: false, freeze_sync: true, decisioning: env.LITHIC_ASA_SECRET ? "LIVE_LITHIC_ASA" : "NOT_ENABLED" }
        : { mode: "AEGIS_PROGRAM_CORE", simulated: true },
      interac: vopay ? { mode: "LIVE_VOPAY_INTERAC", simulated: false } : { mode: "AEGIS_INTERAC_BRIDGE", simulated: true, ...vopayHint },
      bank_eft: vopay
        ? { mode: "LIVE_VOPAY_EFT", simulated: false, note: "CAD payouts from your VoPay balance; on-ledger recipients still settle as book transfers." }
        : { mode: "AEGIS_EFT_BRIDGE", simulated: true, note: "External EFT is simulated; on-ledger recipients settle as book transfers.", ...vopayHint },
      ach_us: column
        ? { mode: "LIVE_COLUMN_ACH", env: columnEnvName(env), simulated: false, note: "USD ACH credits from your Column bank account." }
        : { mode: "AEGIS_ACH_BRIDGE", simulated: true, ...(columnHasKey(env) ? { hint: "COLUMN_API_KEY is set but COLUMN_BANK_ACCOUNT_ID is missing." } : {}) },
      internal_instant: { mode: "INTERNAL_LEDGER", simulated: false },
    },
    webhooks: {
      lithic_asa: Boolean(env.LITHIC_ASA_SECRET),
      lithic_events: Boolean(env.LITHIC_WEBHOOK_SECRET),
      column: Boolean(env.COLUMN_WEBHOOK_SECRET),
    },
    totals: counts,
  });
}

// ───────────────────────────── router ─────────────────────────────

async function route(req: Request, env: Env, rawEnv: Env = env): Promise<Response> {
  const url = new URL(req.url);
  const p = url.pathname.replace(/\/+$/, "") || "/";
  const m = req.method;

  if (m === "OPTIONS") return new Response(null, { status: 204 });

  if (m === "GET" && (p === "/" || p === "/ui")) {
    return new Response(UI_HTML, {
      headers: {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-store",
        "Content-Security-Policy": "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
      },
    });
  }
  if (m === "GET" && p === "/health") return health(env);
  if (m === "POST" && p === "/ui/unlock") return uiUnlock(req, env);
  if (m === "POST" && p === "/webhooks/lithic/asa") return lithicAsa(req, env);
  if (m === "POST" && p === "/webhooks/lithic/events") return lithicEvents(req, env);
  if (m === "POST" && p === "/webhooks/column") return columnWebhook(req, env);

  // Everything under /v1 requires X-API-Key (or a PIN-unlocked UI session).
  if (p.startsWith("/v1/")) {
    const via = await verifyAuth(req, env);
    if (m === "POST" && p === "/v1/admin/api-key/rotate") {
      if (via !== "session") throw new HttpError(403, "API key rotation is only available from the unlocked console");
      return rotateApiKey(env);
    }
    if (p === "/v1/admin/providers" || p === "/v1/admin/providers/clear" || p === "/v1/admin/providers/test") {
      if (via !== "session") throw new HttpError(403, "Provider credentials can only be managed from the unlocked console");
      if (m === "GET" && p === "/v1/admin/providers") return listProviders(rawEnv);
      if (m === "POST" && p === "/v1/admin/providers") return saveProviders(req, rawEnv);
      if (m === "POST" && p === "/v1/admin/providers/clear") return clearProviders(req, rawEnv);
      if (m === "POST" && p === "/v1/admin/providers/test") return testProviders(req, env);
    }
    if (m === "POST" && p === "/v1/admin/accounts/fund") {
      if (via !== "session") throw new HttpError(403, "Funding an account is only available from the unlocked console");
      return fundAccount(req, env);
    }
    if (m === "POST" && p === "/v1/accounts") return createAccount(req, env);
    if (m === "GET" && p === "/v1/accounts") return listAccounts(env);
    if (m === "POST" && p === "/v1/accounts/verify") return verifyAccount(req, env);
    const acctMatch = p.match(/^\/v1\/accounts\/([A-Za-z0-9_]+)$/);
    if (m === "GET" && acctMatch) return getAccount(env, acctMatch[1]);
    if (m === "POST" && p === "/v1/payment-methods") return hostPaymentMethod(req, env);
    if (m === "GET" && p === "/v1/payment-methods") return listPaymentMethods(env, url);
    if (m === "POST" && p === "/v1/cards") return mintCard(req, env);
    if (m === "GET" && p === "/v1/cards") return listCards(env, url);
    if (m === "POST" && p === "/v1/cards/status") return setCardStatus(req, env);
    if (m === "POST" && p === "/v1/auth/jit") return jitAuthorize(req, env);
    if (m === "POST" && p === "/v1/transfers") return railTransfer(req, env);
    if (m === "GET" && p === "/v1/transfers") return listTransfers(env, url);
    if (m === "GET" && p === "/v1/ledger/export.csv") return exportLedgerCsv(env, url);
  }
  throw new HttpError(404, "Not Found");
}

export default {
  async fetch(req: Request, env: Env): Promise<Response> {
    let res: Response;
    try {
      res = await route(req, await effectiveEnv(env), env);
    } catch (e) {
      if (e instanceof HttpError) res = json({ detail: e.detail }, e.status);
      else {
        console.error("unhandled", e instanceof Error ? e.stack : String(e));
        res = json({ detail: "Internal Server Error" }, 500);
      }
    }
    // Python parity: cloudflare_edge_guard middleware headers.
    const h = new Headers(res.headers);
    h.set("X-Aegis-Host", req.headers.get("Host") || "tidal");
    h.set("X-Edge-Ray", req.headers.get("CF-Ray") || "local");
    h.set("X-Client-IP", clientIp(req));
    h.set("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload");
    h.set("X-Content-Type-Options", "nosniff");
    for (const [k, v] of Object.entries(CORS_HEADERS)) h.set(k, v);
    return new Response(res.body, { status: res.status, statusText: res.statusText, headers: h });
  },
} satisfies ExportedHandler<Env>;
