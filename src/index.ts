/**
 * Tidal — Aegis Open-Loop Processor Suite v8.2.0 on Cloudflare Workers + D1.
 *
 * Port of the FastAPI app.py from the Aegis install script. Same models,
 * same field rules, same ledger semantics; SQLite → D1, httpx → fetch.
 *
 * Live rails are used when their credentials are configured as secrets:
 *   LITHIC_API_KEY                                  → card minting via Lithic
 *   VOPAY_ACCOUNT_ID + VOPAY_API_KEY + VOPAY_SHARED_SECRET → Interac e-Transfer via VoPay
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
}

const APP_TITLE = "Aegis Open-Loop Processor Suite";
const APP_VERSION = "8.2.0";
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
    rail: { kind: "str", required: true, pattern: /^(INTERAC_ETRANSFER|BANK_EFT|INTERNAL_INSTANT)$/ },
    recipient: { kind: "str", required: true, minLen: 3, maxLen: 254 },
    recipient_name: { kind: "str", default: "Beneficiary", maxLen: 120 },
    // VoPay limits: Question ≤ 40, Answer ≤ 64, no commas or ampersands.
    security_question: { kind: "str", default: "Aegis Code", pattern: /^[^,&]{1,40}$/ },
    security_answer: { kind: "str", default: "Aegis2026", pattern: /^[^,&]{1,64}$/ },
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

/** Python parity: baas_mint_card — Lithic when LITHIC_API_KEY is set. */
async function baasMintCard(env: Env, holderName: string, limitCents: number) {
  const key = env.LITHIC_API_KEY?.trim();
  if (!key) return { mode: "AEGIS_PROGRAM_CORE", simulated: true, token: `baas_card_${randomHex(6)}` } as const;
  const base = env.LITHIC_ENV === "sandbox" ? "https://sandbox.lithic.com" : "https://api.lithic.com";
  const r = await fetch(`${base}/v1/cards`, {
    method: "POST",
    headers: { Authorization: key, "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify({
      type: "VIRTUAL",
      memo: holderName,
      spend_limit: limitCents,
      spend_limit_duration: "FOREVER",
      state: "OPEN",
    }),
  });
  const text = await r.text();
  let d: any = {};
  try {
    d = JSON.parse(text);
  } catch {
    /* non-JSON error body */
  }
  if (!r.ok || !d.token) {
    throw new HttpError(502, { message: "Lithic card creation failed", provider_status: r.status, provider_error: d?.message ?? d?.debugging_request_id ?? text.slice(0, 300) });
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
async function vopayPost(env: Env, endpoint: string, fields: Record<string, string | undefined>): Promise<any> {
  const base = vopayBase(env);
  if (!vopayHasKeys(env) || !base) throw new HttpError(503, "VoPay is not configured (needs VOPAY_ACCOUNT_ID, VOPAY_API_KEY, VOPAY_SHARED_SECRET and VOPAY_API_BASE)");
  const apiKey = env.VOPAY_API_KEY!.trim();
  const signature = await sha1Hex(apiKey + env.VOPAY_SHARED_SECRET!.trim() + new Date().toISOString().slice(0, 10));
  const form = new URLSearchParams({ AccountID: env.VOPAY_ACCOUNT_ID!.trim(), Key: apiKey, Signature: signature });
  for (const [k, v] of Object.entries(fields)) if (v !== undefined && v !== "") form.set(k, v);

  let r: Response;
  try {
    r = await fetch(`${base}/api/v2/${endpoint}`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json" },
      body: form.toString(),
      signal: AbortSignal.timeout(20_000),
    });
  } catch (e) {
    throw new ProviderUncertain(`VoPay did not answer (${e instanceof Error ? e.name : "network error"})`);
  }
  const text = await r.text();
  let d: any = null;
  try {
    d = JSON.parse(text);
  } catch {
    /* non-JSON */
  }
  if (r.status >= 500) throw new ProviderUncertain(`VoPay returned HTTP ${r.status}`);
  if (r.status >= 400 || (d && (d.Success === false || d.Success === "false"))) {
    throw new HttpError(502, { message: `VoPay refused ${endpoint}`, provider_status: r.status, provider_error: d?.ErrorMessage ?? text.slice(0, 300) });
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

// ───────────────────────────── handlers: accounts ─────────────────────────────

async function createAccount(req: Request, env: Env): Promise<Response> {
  const b = validate(await readJson(req), schemas.createAcct(env));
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
  const res = await env.DB.prepare("UPDATE issued_cards SET status = ?1 WHERE card_id = ?2").bind(b.status, b.card_id).run();
  if (!res.meta.changes) throw new HttpError(404, "Card not found");
  const card = await env.DB.prepare(`SELECT ${CARD_COLS} FROM issued_cards WHERE card_id = ?1`).bind(b.card_id).first();
  return json(card);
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
   * Live VoPay rail: reserve the funds first (PENDING), call VoPay, then
   *  • success            → TRANSMITTED (accepted by VoPay; EFT can still be returned later)
   *  • explicit refusal   → FAILED and the debit is reversed
   *  • outcome unknown    → stays PENDING and funds stay held (never reversed on a guess)
   */
  const liveVopay = async (o: { toAccount: string; mode: string; recipient: string; send: () => Promise<{ ref: string; status: string }> }) => {
    if ((await run({ ...common, toAccount: o.toAccount, externalRef: null, status: "PENDING", mode: o.mode })) === "dup") return dupResponse();
    try {
      const res = await o.send();
      await env.DB.prepare("UPDATE ledger_transfers SET status = 'TRANSMITTED', external_ref = ?1 WHERE transfer_id = ?2").bind(res.ref, transferId).run();
      return json({ transfer_id: transferId, status: "TRANSMITTED", provider_status: res.status, rail: b.rail, mode: o.mode, simulated: false, ref: res.ref, recipient: o.recipient, amount_cents: b.amount_cents, currency: "CAD", fintrac_flag: fintrac }, 201);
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
            detail: `${e.message}. VoPay may or may not have processed this transfer, so the funds stay held and nothing was reversed. Check the VoPay dashboard for client reference ${transferId} before retrying, and do not resend under a new idempotency key.`,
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

    return liveVopay({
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
    return liveVopay({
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
              (SELECT COALESCE(SUM(balance_cents),0) FROM accounts WHERE currency = 'USD') AS usd_book_cents`,
    ).first(),
    env.DB.prepare("SELECT 1 AS ok").first(),
  ]);
  const vopay = vopayConfigured(env);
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
    },
    rails: {
      card_issuing: env.LITHIC_API_KEY ? { mode: "LIVE_LITHIC_SPONSOR", env: env.LITHIC_ENV ?? "production", simulated: false } : { mode: "AEGIS_PROGRAM_CORE", simulated: true },
      interac: vopay ? { mode: "LIVE_VOPAY_INTERAC", simulated: false } : { mode: "AEGIS_INTERAC_BRIDGE", simulated: true, ...vopayHint },
      bank_eft: vopay
        ? { mode: "LIVE_VOPAY_EFT", simulated: false, note: "CAD payouts from your VoPay balance; on-ledger recipients still settle as book transfers." }
        : { mode: "AEGIS_EFT_BRIDGE", simulated: true, note: "External EFT is simulated; on-ledger recipients settle as book transfers.", ...vopayHint },
      internal_instant: { mode: "INTERNAL_LEDGER", simulated: false },
    },
    totals: counts,
  });
}

// ───────────────────────────── router ─────────────────────────────

async function route(req: Request, env: Env): Promise<Response> {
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

  // Everything under /v1 requires X-API-Key (or a PIN-unlocked UI session).
  if (p.startsWith("/v1/")) {
    const via = await verifyAuth(req, env);
    if (m === "POST" && p === "/v1/admin/api-key/rotate") {
      if (via !== "session") throw new HttpError(403, "API key rotation is only available from the unlocked console");
      return rotateApiKey(env);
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
      res = await route(req, env);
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
