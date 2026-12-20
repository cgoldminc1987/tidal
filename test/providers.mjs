// Console-managed provider credentials: paste keys in the console API instead of `wrangler secret put`.
//   .dev.vars needs: GATEWAY_API_KEY, UI_LOCK_PIN=123456, COLUMN_API_BASE=http://127.0.0.1:8801,
//                    COLUMN_WEBHOOK_SECRET=env_wh_secret   (a Worker-level value, to prove it wins over the console)
//   npx wrangler dev   then:
//   TIDAL_URL=http://127.0.0.1:8787 TIDAL_API_KEY=<GATEWAY_API_KEY> PIN=123456 node test/providers.mjs
import http from "node:http";
import crypto from "node:crypto";

const BASE = (process.env.TIDAL_URL || "http://127.0.0.1:8787").replace(/\/$/, "");
const KEY = process.env.TIDAL_API_KEY;
const PIN = process.env.PIN || "123456";
if (!KEY) throw new Error("TIDAL_API_KEY is required");
const SECRET_KEY = "test_consolekey1234";
const ENV_WH = "env_wh_secret";

// Mock Column that only accepts the key pasted into the console.
const seen = [];
const probes = [];
const mock = http.createServer((req, res) => {
  let raw = "";
  req.on("data", (c) => (raw += c));
  req.on("end", () => {
    if (req.method !== "GET") seen.push({ auth: req.headers.authorization, body: raw ? JSON.parse(raw) : null });
    const reply = (st, b) => { res.writeHead(st, { "Content-Type": "application/json" }); res.end(JSON.stringify(b)); };
    if (req.headers.authorization !== "Basic " + Buffer.from(":" + SECRET_KEY).toString("base64")) return reply(401, { code: "unauthorized", message: "bad key" });
    if (req.method === "GET" && req.url.startsWith("/bank-accounts")) {
      probes.push(req.url);
      if (req.url === "/bank-accounts/bacc_console" || req.url.startsWith("/bank-accounts?")) return reply(200, { id: "bacc_console", balances: { available_amount: 123456789 } });
      return reply(404, { code: "not_found", message: "no such bank account" });
    }
    reply(200, { id: "acht_console_1", status: "INITIATED", idempotency_key: req.headers["idempotency-key"] });
  });
});
await new Promise((r) => mock.listen(8801, "127.0.0.1", r));

let pass = 0, fail = 0;
const ok = (c, l, x) => { if (c) { pass++; console.log(`  ✓ ${l}`); } else { fail++; console.log(`  ✗ ${l}`, x !== undefined ? JSON.stringify(x) : ""); } };
const req = async (method, path, { body, headers } = {}) => {
  const r = await fetch(BASE + path, { method, headers: { "Content-Type": "application/json", ...headers }, body: body ? JSON.stringify(body) : undefined });
  const text = await r.text();
  let json = null; try { json = JSON.parse(text); } catch { /* */ }
  return { status: r.status, body: json, text };
};
const apiKey = (m, p, body) => req(m, p, { body, headers: { "X-API-Key": KEY } });

console.log(`Provider credentials test → ${BASE}`);
const unlock = await req("POST", "/ui/unlock", { body: { pin: PIN } });
ok(unlock.status === 200 && unlock.body.token, "console unlocks with the PIN");
const sess = { Authorization: "Bearer " + unlock.body.token };
const con = (m, p, body) => req(m, p, { body, headers: sess });

let r = await apiKey("GET", "/v1/admin/providers");
ok(r.status === 403, "API-key callers cannot read or change provider credentials", r.status);
r = await req("GET", "/v1/admin/providers");
ok(r.status === 401, "unauthenticated callers are rejected");

r = await con("GET", "/v1/admin/providers");
const by = (b) => Object.fromEntries(b.fields.map((f) => [f.name, f]));
ok(r.status === 200 && Object.values(by(r.body)).filter((f) => f.source === "console").length === 0, "nothing stored initially");
ok(by(r.body).COLUMN_WEBHOOK_SECRET.source === "worker", "Worker-level value is reported as source=worker");
r = await req("GET", "/health");
ok(r.body.rails.ach_us.simulated === true && r.body.config.funding_locked === false, "ACH is simulated and funding is open before any key is pasted");
const early = await apiKey("POST", "/v1/accounts", { holder_name: "Early Opener", currency: "USD", initial_deposit_cents: 70000 });
ok(early.status === 201 && early.body.balance_cents === 70000, "while simulated, opening balances are allowed", early.body);

r = await con("POST", "/v1/admin/providers", { values: { COLUMN_API_KEY: "abc", COLUMN_BANK_ACCOUNT_ID: "bacc_console" } });
ok(r.status === 422 && r.body.detail.problems.COLUMN_API_KEY, "bad key format rejected with the reason", r.body);
r = await con("GET", "/v1/admin/providers");
ok(by(r.body).COLUMN_BANK_ACCOUNT_ID.source === null, "all-or-nothing: valid fields in a rejected request are not saved");
r = await con("POST", "/v1/admin/providers", { values: { NOT_A_FIELD: "x" } });
ok(r.status === 422, "unknown credential names rejected");
r = await con("POST", "/v1/admin/providers", { values: { VOPAY_API_BASE: "https://evil.example.com" } });
ok(r.status === 422, "VoPay host outside vopay.com rejected from the console");
r = await con("POST", "/v1/admin/providers", { values: { LITHIC_ASA_SECRET: "whsec_not base64!" } });
ok(r.status === 422, "malformed whsec_ secret rejected");

r = await con("POST", "/v1/admin/providers", { values: { COLUMN_API_KEY: SECRET_KEY, COLUMN_BANK_ACCOUNT_ID: "bacc_console", COLUMN_WEBHOOK_SECRET: "console_wh_secret", VOPAY_API_KEY: "" } });
ok(r.status === 200 && r.body.saved.includes("COLUMN_API_KEY") && !r.body.saved.includes("VOPAY_API_KEY"), "valid values saved, blanks skipped", r.body);
ok(r.body.shadowed_by_worker_secret?.includes("COLUMN_WEBHOOK_SECRET"), "console value for a Worker-set name is flagged as ignored", r.body);
ok(!r.text.includes(SECRET_KEY), "save response does not echo the key");

r = await con("GET", "/v1/admin/providers");
ok(by(r.body).COLUMN_API_KEY.source === "console" && by(r.body).COLUMN_API_KEY.hint === "••••1234" && !r.text.includes(SECRET_KEY), "listing shows source and last 4 only", by(r.body).COLUMN_API_KEY);
ok(by(r.body).COLUMN_BANK_ACCOUNT_ID.hint === "bacc_console", "non-secret IDs show in full");
ok(by(r.body).COLUMN_WEBHOOK_SECRET.source === "worker" && by(r.body).COLUMN_WEBHOOK_SECRET.console_value_shadowed === true, "Worker secret still wins over the console value");

r = await req("GET", "/health");
ok(r.body.rails.ach_us.mode === "LIVE_COLUMN_ACH" && r.body.rails.ach_us.env === "sandbox" && r.text && !r.text.includes(SECRET_KEY), "pasting the key flips ACH to LIVE (sandbox) immediately");
ok(r.body.config.funding_locked === true && r.body.config.unfunded_opening_cents === 70000, "going live locks funding and reports the unfunded opening balance", r.body.config);

// ── funding lockdown while a live rail is on
let lk = await apiKey("POST", "/v1/accounts", { holder_name: "Sneaky", currency: "USD", initial_deposit_cents: 100 });
ok(lk.status === 422 && lk.body.detail.funding_locked === true, "opening balance refused while live", lk.body);
lk = await apiKey("POST", "/v1/accounts", { holder_name: "Zero Opener", currency: "USD" });
ok(lk.status === 201 && lk.body.balance_cents === 0, "account without an opening balance is fine (default becomes 0)", lk.body);
const zero = lk.body;
await apiKey("POST", "/v1/accounts/verify", { account_number: zero.account_number, verification_token: zero.verification_token });
lk = await apiKey("POST", "/v1/admin/accounts/fund", { account_number: zero.account_number, amount_cents: 5000, reason: "api attempt" });
ok(lk.status === 403, "API-key callers cannot fund accounts");
lk = await con("POST", "/v1/admin/accounts/fund", { account_number: zero.account_number, amount_cents: 5000 });
ok(lk.status === 422, "funding requires a reason");
lk = await con("POST", "/v1/admin/accounts/fund", { account_number: "9999999", amount_cents: 5000, reason: "no such account" });
ok(lk.status === 404, "funding an unknown account is a 404");
const fkey = `fundkey-${Date.now()}`;
lk = await con("POST", "/v1/admin/accounts/fund", { account_number: zero.account_number, amount_cents: 5000, reason: "Column ACH 2026-10-28", idempotency_key: fkey });
ok(lk.status === 201 && lk.body.balance_cents === 5000 && lk.body.mode === "OPERATOR_FUNDING", "console funding credits the account", lk.body);
lk = await con("POST", "/v1/admin/accounts/fund", { account_number: zero.account_number, amount_cents: 5000, reason: "Column ACH 2026-10-28", idempotency_key: fkey });
ok(lk.body.deduplicated === true && (await apiKey("GET", `/v1/accounts/${zero.account_id}`)).body.balance_cents === 5000, "repeating the same funding key credits only once");
const led = (await apiKey("GET", "/v1/transfers?limit=1000")).body.data.find((t) => t.mode === "OPERATOR_FUNDING" && t.to_account === zero.account_number);
ok(led && led.memo === "Column ACH 2026-10-28" && led.status === "SETTLED" && led.from_account === "OPERATOR_FUNDING", "funding is a logged ledger entry with its reason", led);

// The key pasted into the console is the one used on the wire.
const acct = zero;
r = await apiKey("POST", "/v1/transfers", { idempotency_key: `p-${Date.now()}`, from_account_number: acct.account_number, rail: "ACH_US", recipient: "021000021-123456789", recipient_name: "Pat Payee", amount_cents: 1500 });
ok(r.status === 201 && r.body.status === "TRANSMITTED" && r.body.mode === "LIVE_COLUMN_ACH", "ACH sent using the console-stored key", r.body);
ok(seen.length === 1 && seen[0].auth === "Basic " + Buffer.from(":" + SECRET_KEY).toString("base64"), "Column received Basic auth built from the stored key");

// Webhook: the Worker-level secret is the one that verifies.
const sign = (s, raw) => crypto.createHmac("sha256", s).update(raw).digest("hex");
const evBody = JSON.stringify({ id: "evnt_1", type: "ach.outgoing_transfer.completed", data: { id: "acht_console_1" } });
let w = await fetch(BASE + "/webhooks/column", { method: "POST", headers: { "Column-Signature": sign(ENV_WH, evBody) }, body: evBody });
ok(w.status === 200, "webhook verifies with the Worker-level secret");
w = await fetch(BASE + "/webhooks/column", { method: "POST", headers: { "Column-Signature": sign("console_wh_secret", evBody) }, body: evBody });
ok(w.status === 401, "webhook signed with the shadowed console secret is rejected");

// ── Test connection (read-only)
r = await apiKey("POST", "/v1/admin/providers/test", {});
ok(r.status === 403, "API-key callers cannot run connection tests");
r = await req("POST", "/v1/admin/providers/test", { body: {} });
ok(r.status === 401, "unauthenticated callers cannot run connection tests");
r = await con("POST", "/v1/admin/providers/test", { provider: "nope" });
ok(r.status === 422, "unknown provider rejected");
r = await con("POST", "/v1/admin/providers/test", { provider: "column" });
let col = r.body?.results?.[0];
ok(r.status === 200 && col.state === "connected" && col.environment === "sandbox" && col.live_rail === true && /bacc_console/.test(col.detail), "Column test: key accepted, bank account found, sandbox, rail on", r.body);
ok(!r.text.includes(SECRET_KEY) && !r.text.includes("123456789"), "test result never carries the key or balances");
ok(probes.at(-1) === "/bank-accounts/bacc_console" && seen.length === 1, "Column test is a single read-only GET (no transfer sent)", { probes, sent: seen.length });
r = await con("POST", "/v1/admin/providers", { values: { COLUMN_BANK_ACCOUNT_ID: "bacc_missing" } });
r = await con("POST", "/v1/admin/providers/test", { provider: "column" });
ok(r.body.results[0].state === "error" && /bacc_missing/.test(r.body.results[0].detail), "Column test: key fine but bank account missing is a clear PROBLEM", r.body);
await con("POST", "/v1/admin/providers", { values: { COLUMN_BANK_ACCOUNT_ID: "bacc_console", COLUMN_API_KEY: "test_wrongkey99999" } });
r = await con("POST", "/v1/admin/providers/test", { provider: "column" });
ok(r.body.results[0].state === "rejected" && /rejected/i.test(r.body.results[0].detail), "Column test: wrong key is REJECTED", r.body);
await con("POST", "/v1/admin/providers", { values: { COLUMN_API_KEY: SECRET_KEY } });
r = await con("POST", "/v1/admin/providers/test", {});
const all = Object.fromEntries(r.body.results.map((x) => [x.provider, x]));
ok(all.column.state === "connected" && all.lithic.state === "not_configured" && all.vopay.state === "not_configured", "test-all reports each provider (unconfigured ones say so)", r.body);
ok(/sandbox/i.test(all.lithic.detail), "Lithic hint points at the free sandbox");

// Environment is a console choice
r = await con("POST", "/v1/admin/providers", { values: { LITHIC_ENV: "staging" } });
ok(r.status === 422 && r.body.detail.problems.LITHIC_ENV, "environment must be production or sandbox");
r = await con("POST", "/v1/admin/providers", { values: { LITHIC_ENV: "sandbox", VOPAY_ENV: "sandbox" } });
ok(r.status === 200 && r.body.saved.includes("LITHIC_ENV") && r.body.saved.includes("VOPAY_ENV") && !r.body.shadowed_by_worker_secret.length, "Lithic/VoPay environment can be set from the console (no Worker var in the way)", r.body);
r = await con("GET", "/v1/admin/providers");
ok(by(r.body).LITHIC_ENV.choices?.includes("sandbox") && by(r.body).LITHIC_ENV.hint === "sandbox", "listing offers the environment choices and shows the saved one");
await con("POST", "/v1/admin/providers/clear", { names: ["LITHIC_ENV", "VOPAY_ENV"] });

// Clearing
r = await con("POST", "/v1/admin/providers/clear", { names: ["COLUMN_API_KEY"] });
ok(r.status === 200, "clear a credential");
r = await req("GET", "/health");
ok(r.body.rails.ach_us.simulated === true, "clearing the key drops ACH back to simulated");
r = await con("POST", "/v1/admin/providers/clear", { names: ["NOPE"] });
ok(r.status === 422, "clear rejects unknown names");
await con("POST", "/v1/admin/providers/clear", { names: ["COLUMN_BANK_ACCOUNT_ID", "COLUMN_WEBHOOK_SECRET"] });

console.log(`\n${pass} passed, ${fail} failed`);
mock.close();
process.exit(fail ? 1 : 0);
