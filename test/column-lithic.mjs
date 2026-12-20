// Column ACH + Lithic card test: runs local mocks of both providers and drives Tidal against them.
//   1. .dev.vars needs (besides GATEWAY_API_KEY and UI_LOCK_PIN):
//        COLUMN_API_KEY=test_mockkey            COLUMN_BANK_ACCOUNT_ID=bacc_mock
//        COLUMN_API_BASE=http://127.0.0.1:8801  COLUMN_WEBHOOK_SECRET=column_mock_signing_secret
//        LITHIC_API_KEY=lithic_mock_key         LITHIC_API_BASE=http://127.0.0.1:8802
//        LITHIC_ASA_SECRET=whsec_<base64>       LITHIC_WEBHOOK_SECRET=whsec_<base64>   (export the same two as ASA_SECRET / EVENTS_SECRET below)
//   2. npx wrangler dev   (local D1 migrated)
//   3. TIDAL_URL=http://127.0.0.1:8787 TIDAL_API_KEY=<GATEWAY_API_KEY> COLUMN_WEBHOOK_SECRET=... \
//        ASA_SECRET=whsec_... EVENTS_SECRET=whsec_... PIN=<UI_LOCK_PIN> node test/column-lithic.mjs
// Nothing here touches a real provider or real money.
import http from "node:http";
import crypto from "node:crypto";

const BASE = (process.env.TIDAL_URL || "http://127.0.0.1:8787").replace(/\/$/, "");
const KEY = process.env.TIDAL_API_KEY;
const COL_WH = process.env.COLUMN_WEBHOOK_SECRET;
const ASA_SECRET = process.env.ASA_SECRET;
const EVENTS_SECRET = process.env.EVENTS_SECRET;
if (!KEY || !COL_WH || !ASA_SECRET || !EVENTS_SECRET) throw new Error("TIDAL_API_KEY, COLUMN_WEBHOOK_SECRET, ASA_SECRET and EVENTS_SECRET are required");
const COL = { key: "test_mockkey", bank: "bacc_mock", port: 8801 };
const LIT = { key: "lithic_mock_key", port: 8802 };

// ───────── mock Column ─────────
const colCalls = [];
const colServer = http.createServer((req, res) => {
  let raw = "";
  req.on("data", (c) => (raw += c));
  req.on("end", () => {
    const reply = (status, body) => { res.writeHead(status, { "Content-Type": "application/json" }); res.end(JSON.stringify(body)); };
    const err = (status, code, message) => reply(status, { type: "invalid_request_error", code, message, documentation_url: "https://docs.column.com", details: null });
    const body = raw ? JSON.parse(raw) : {};
    colCalls.push({ method: req.method, url: req.url, headers: req.headers, body });
    if (req.headers.authorization !== "Basic " + Buffer.from(":" + COL.key).toString("base64")) return err(401, "unauthorized", "bad key");
    if (req.method !== "POST" || req.url !== "/transfers/ach") return err(404, "not_found", "no such route");
    const idemKey = req.headers["idempotency-key"];
    if (!idemKey) return err(400, "missing_idempotency_key", "Idempotency-Key header required");
    const missing = ["amount", "currency_code", "entry_class_code", "type"].filter((k) => body[k] === undefined);
    if (!body.bank_account_id && !body.account_number_id) missing.push("bank_account_id");
    if (!body.counterparty_id && !(body.counterparty?.routing_number && body.counterparty?.account_number)) missing.push("counterparty");
    if (missing.length) return err(400, "validation_error", `Missing: ${missing.join(",")}`);
    if (!Number.isInteger(body.amount)) return err(400, "validation_error", "amount must be integer cents");
    if (body.amount === 1313) return err(400, "insufficient_balance", "Bank account has insufficient balance");
    if (body.amount === 1414) return reply(503, { error: "upstream unavailable" });
    reply(200, { id: `acht_mock_${colCalls.length}`, status: "INITIATED", amount: body.amount, currency_code: body.currency_code, type: body.type, entry_class_code: body.entry_class_code, bank_account_id: body.bank_account_id, idempotency_key: idemKey });
  });
});
await new Promise((r) => colServer.listen(COL.port, "127.0.0.1", r));

// ───────── mock Lithic ─────────
const litCalls = [];
let litCards = 0;
const litServer = http.createServer((req, res) => {
  let raw = "";
  req.on("data", (c) => (raw += c));
  req.on("end", () => {
    const reply = (status, body) => { res.writeHead(status, { "Content-Type": "application/json" }); res.end(JSON.stringify(body)); };
    const body = raw ? JSON.parse(raw) : {};
    litCalls.push({ method: req.method, url: req.url, headers: req.headers, body });
    if (req.headers.authorization !== LIT.key) return reply(401, { message: "Invalid API key" });
    if (req.method === "GET" && req.url === "/v1/cards?page_size=1") return reply(200, { data: [], has_more: false });
    if (req.method === "POST" && req.url === "/v1/cards") {
      litCards++;
      return reply(200, { token: `lit_card_${litCards}`, last_four: String(1000 + litCards), exp_month: "08", exp_year: "2029", state: body.state, type: body.type, spend_limit: body.spend_limit });
    }
    const m = req.url.match(/^\/v1\/cards\/([^/]+)$/);
    if (req.method === "PATCH" && m) {
      if (m[1] === "lit_card_2") return reply(400, { message: "Card is closed" });
      if (!["OPEN", "PAUSED", "CLOSED"].includes(body.state)) return reply(422, { message: "bad state" });
      return reply(200, { token: m[1], state: body.state });
    }
    reply(404, { message: "not found" });
  });
});
await new Promise((r) => litServer.listen(LIT.port, "127.0.0.1", r));


// With a live rail on, opening balances are refused; tests fund accounts through the console like an operator would.
const PIN = process.env.PIN || "123456";
const unlocked = await (await fetch(BASE + "/ui/unlock", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ pin: PIN }) })).json();
if (!unlocked.token) throw new Error("Console unlock failed: set PIN to the UI_LOCK_PIN in .dev.vars");
const fund = async (accountNumber, cents) => {
  const r = await fetch(BASE + "/v1/admin/accounts/fund", { method: "POST", headers: { "Content-Type": "application/json", Authorization: "Bearer " + unlocked.token }, body: JSON.stringify({ account_number: accountNumber, amount_cents: cents, reason: "test funding" }) });
  if (r.status !== 201) throw new Error("fund failed " + r.status + " " + (await r.text()));
};

let pass = 0, fail = 0;
const ok = (c, l, x) => { if (c) { pass++; console.log(`  ✓ ${l}`); } else { fail++; console.log(`  ✗ ${l}`, x !== undefined ? JSON.stringify(x) : ""); } };
const call = async (method, path, body) => {
  const r = await fetch(BASE + path, { method, headers: { "Content-Type": "application/json", "X-API-Key": KEY }, body: body ? JSON.stringify(body) : undefined });
  return { status: r.status, body: await r.json() };
};
const idem = (p) => `${p}-${Date.now()}-${Math.random().toString(16).slice(2)}`;
const newAccount = async (currency, deposit, name = "Test Holder") => {
  const a = (await call("POST", "/v1/accounts", { holder_name: name, currency })).body;
  await call("POST", "/v1/accounts/verify", { account_number: a.account_number, verification_token: a.verification_token });
  if (deposit > 0) await fund(a.account_number, deposit);
  return a;
};
const bal = async (a) => (await call("GET", `/v1/accounts/${a.account_id}`)).body.balance_cents;
const transfers = async () => (await call("GET", "/v1/transfers?limit=1000")).body.data;

// Column signs the raw body: HMAC-SHA256 hex in Column-Signature.
const colWebhook = async (event, { sign = true } = {}) => {
  const raw = JSON.stringify(event);
  const headers = { "Content-Type": "application/json" };
  if (sign) headers["Column-Signature"] = crypto.createHmac("sha256", COL_WH).update(raw).digest("hex");
  const r = await fetch(BASE + "/webhooks/column", { method: "POST", headers, body: raw });
  return { status: r.status, body: await r.json() };
};
// Lithic uses Standard Webhooks: base64 HMAC-SHA256 over "<id>.<timestamp>.<body>", key = base64 part of whsec_.
const lithicPost = async (path, secret, payload, { ts = Math.floor(Date.now() / 1000), id = `msg_${crypto.randomUUID()}`, tamper = false } = {}) => {
  const raw = JSON.stringify(payload);
  const sig = crypto.createHmac("sha256", Buffer.from(secret.replace(/^whsec_/, ""), "base64")).update(`${id}.${ts}.${raw}`).digest("base64");
  const headers = { "Content-Type": "application/json", "webhook-id": id, "webhook-timestamp": String(ts), "webhook-signature": `v1,${tamper ? "AAAA" + sig.slice(4) : sig}` };
  const r = await fetch(BASE + path, { method: "POST", headers, body: raw });
  return { status: r.status, body: await r.json() };
};
const asa = (p, o) => lithicPost("/webhooks/lithic/asa", ASA_SECRET, p, o);
const events = (p, o) => lithicPost("/webhooks/lithic/events", EVENTS_SECRET, p, o);
const auth = (token, cardToken, cents, extra = {}) => ({
  token, created: "2026-12-20T10:00:00Z", status: "AUTHORIZATION",
  amounts: { cardholder: { amount: cents, currency: "USD" }, hold: { amount: cents, currency: "USD" } },
  merchant: { descriptor: "COFFEE SHOP", mcc: "5814" }, card: { token: cardToken, state: "OPEN" }, ...extra,
});

console.log(`Column + Lithic test → ${BASE} (mock Column :${COL.port}, mock Lithic :${LIT.port})`);
let r = await call("GET", "/health");
ok(r.body.rails.ach_us.mode === "LIVE_COLUMN_ACH" && r.body.rails.ach_us.env === "sandbox" && !r.body.rails.ach_us.simulated, "health: ACH reports LIVE (sandbox key)", r.body.rails.ach_us);
ok(r.body.rails.card_issuing.mode === "LIVE_LITHIC_SPONSOR" && r.body.rails.card_issuing.decisioning === "LIVE_LITHIC_ASA", "health: cards LIVE with ASA decisioning", r.body.rails.card_issuing);
ok(r.body.webhooks.column && r.body.webhooks.lithic_asa && r.body.webhooks.lithic_events, "health: webhooks enabled", r.body.webhooks);

// ═════════ Column ACH ═════════
console.log("— Column ACH —");
const U = await newAccount("USD", 100000, "Usd Holder");
const CAD = await newAccount("CAD", 100000, "Cad Holder");

r = await call("POST", "/v1/transfers", { idempotency_key: idem("a1"), from_account_number: U.account_number, rail: "ACH_US", recipient: "021000021-123456789", recipient_name: "Pat Payee", amount_cents: 2500, memo: "Invoice 9", account_type: "savings" });
ok(r.status === 201 && r.body.status === "TRANSMITTED" && r.body.mode === "LIVE_COLUMN_ACH" && r.body.ref?.startsWith("acht_mock_") && r.body.currency === "USD", "ACH credit transmitted", r.body);
const c1 = colCalls.find((c) => c.url === "/transfers/ach");
ok(c1 && c1.headers.authorization === "Basic " + Buffer.from(":" + COL.key).toString("base64"), "Column auth: Basic with empty username", c1?.headers.authorization);
ok(c1 && c1.headers["idempotency-key"] && c1.body.amount === 2500 && c1.body.currency_code === "USD" && c1.body.type === "CREDIT" && c1.body.entry_class_code === "PPD" && c1.body.bank_account_id === COL.bank, "Column body: integer cents, USD, CREDIT, PPD for a person, bank account", c1?.body);
ok(c1?.body.counterparty?.routing_number === "021000021" && c1.body.counterparty.account_number === "123456789" && c1.body.counterparty.account_type === "savings" && c1.body.counterparty.name === "Pat Payee" && c1.body.counterparty.routing_number_type === "aba", "Column counterparty fields", c1?.body.counterparty);
ok((await bal(U)) === 97500, "balance debited 25.00");

r = await call("POST", "/v1/transfers", { idempotency_key: idem("a2"), from_account_number: U.account_number, rail: "ACH_US", recipient: "011000015-55512345", recipient_name: "Acme Supplies Ltd", amount_cents: 1000 });
const c2 = colCalls.filter((c) => c.url === "/transfers/ach")[1];
ok(r.status === 201 && c2?.body.entry_class_code === "CCD", "business name → CCD", c2?.body);
r = await call("POST", "/v1/transfers", { idempotency_key: idem("a3"), from_account_number: U.account_number, rail: "ACH_US", recipient: "011000015-55512345", recipient_name: "Jane Doe", amount_cents: 1000, entry_class_code: "CCD" });
const c3 = colCalls.filter((c) => c.url === "/transfers/ach")[2];
ok(r.status === 201 && c3?.body.entry_class_code === "CCD", "explicit entry_class_code wins", c3?.body);
const callsBefore = colCalls.length;

r = await call("POST", "/v1/transfers", { idempotency_key: idem("a4"), from_account_number: U.account_number, rail: "ACH_US", recipient: "021000022-123456789", recipient_name: "Bad Aba", amount_cents: 1000 });
ok(r.status === 422, "invalid ABA checksum rejected before any call", r.body);
r = await call("POST", "/v1/transfers", { idempotency_key: idem("a5"), from_account_number: CAD.account_number, rail: "ACH_US", recipient: "021000021-123456789", recipient_name: "Cad Acct", amount_cents: 1000 });
ok(r.status === 422 && /USD/.test(JSON.stringify(r.body)), "CAD account cannot send ACH", r.body);
ok(colCalls.length === callsBefore, "no Column call made for rejected requests");

// explicit refusal → FAILED + reversed
let b0 = await bal(U);
r = await call("POST", "/v1/transfers", { idempotency_key: idem("a6"), from_account_number: U.account_number, rail: "ACH_US", recipient: "021000021-123456789", recipient_name: "Refused Rita", amount_cents: 1313 });
ok(r.status === 502 && r.body.detail?.provider_code === "insufficient_balance", "Column refusal → 502 with provider code", r.body);
ok((await bal(U)) === b0, "refused ACH: balance restored");
ok((await transfers()).some((t) => t.rail === "ACH_US" && t.status === "FAILED" && t.amount_cents === 1313), "refused ACH: ledger row FAILED");

// unknown outcome → PENDING, funds held, retry doesn't resend
const pendKey = idem("a7");
r = await call("POST", "/v1/transfers", { idempotency_key: pendKey, from_account_number: U.account_number, rail: "ACH_US", recipient: "021000021-123456789", recipient_name: "Held Harry", amount_cents: 1414 });
ok(r.status === 202 && r.body.status === "PENDING" && r.body.funds_held === true && /Column/.test(r.body.detail), "Column 5xx → 202 PENDING, funds held", r.body);
ok((await bal(U)) === b0 - 1414, "uncertain ACH: funds stay held");
const sent = colCalls.length;
r = await call("POST", "/v1/transfers", { idempotency_key: pendKey, from_account_number: U.account_number, rail: "ACH_US", recipient: "021000021-123456789", recipient_name: "Held Harry", amount_cents: 1414 });
ok(r.body.deduplicated === true && colCalls.length === sent, "retry with same key is deduplicated and not resent");

// webhooks
console.log("— Column webhooks —");
r = await colWebhook({ id: "evnt_1", type: "ach.outgoing_transfer.completed", data: { id: "acht_mock_1" } }, { sign: false });
ok(r.status === 401, "unsigned Column webhook rejected");
const bodyRaw = JSON.stringify({ id: "evnt_1", type: "ach.outgoing_transfer.completed", data: { id: "acht_mock_1" } });
const badSig = await fetch(BASE + "/webhooks/column", { method: "POST", headers: { "Column-Signature": "00".repeat(32) }, body: bodyRaw });
ok(badSig.status === 401, "wrong-signature Column webhook rejected");

const firstRef = (await transfers()).find((t) => t.rail === "ACH_US" && t.status === "TRANSMITTED" && t.amount_cents === 2500).external_ref;
r = await colWebhook({ id: "evnt_2", type: "ach.outgoing_transfer.completed", data: { id: firstRef } });
ok(r.status === 200 && r.body.action === "settled", "completed → ledger SETTLED", r.body);
ok((await transfers()).find((t) => t.external_ref === firstRef).status === "SETTLED", "ledger row is SETTLED");

b0 = await bal(U);
r = await colWebhook({ id: "evnt_3", type: "ach.outgoing_transfer.returned", data: { id: firstRef } });
ok(r.status === 200 && /returned/.test(r.body.action), "returned → funds go back", r.body);
ok((await bal(U)) === b0 + 2500, "returned ACH credited back 25.00");
ok((await transfers()).find((t) => t.external_ref === firstRef).status === "RETURNED", "ledger row is RETURNED");
r = await colWebhook({ id: "evnt_3", type: "ach.outgoing_transfer.returned", data: { id: firstRef } });
ok((await bal(U)) === b0 + 2500, "replayed return does not credit twice");

// the PENDING transfer is adopted by idempotency key, then a return restores its funds
b0 = await bal(U);
r = await colWebhook({ id: "evnt_4", type: "ach.outgoing_transfer.initiated", data: { id: "acht_late_1", idempotency_key: pendKey } });
let pend = (await transfers()).find((t) => t.idempotency_key === pendKey);
ok(r.status === 200 && pend.status === "TRANSMITTED" && pend.external_ref === "acht_late_1", "late webhook confirms the PENDING transfer by idempotency key", pend);
r = await colWebhook({ id: "evnt_5", type: "ach.outgoing_transfer.returned", data: { id: "acht_late_1" } });
ok((await bal(U)) === b0 + 1414, "return of the adopted transfer restores its funds");
r = await colWebhook({ id: "evnt_6", type: "ach.incoming_transfer.settled", data: { id: "x" } });
ok(r.status === 200 && r.body.ignored, "unrelated event ignored with 200");

// ═════════ Lithic ═════════
console.log("— Lithic cards —");
const L = await newAccount("USD", 50000, "Lit Holder");
r = await call("POST", "/v1/cards", { account_id: L.account_id, cardholder_name: "Lit Holder", pin: "1234", spend_limit_cents: 20000 });
ok(r.status === 201 && r.body.mode === "LIVE_LITHIC_SPONSOR" && r.body.external_card_token === "lit_card_1" && r.body.last4 === "1001", "card minted via Lithic", r.body);
const mint = litCalls.find((c) => c.method === "POST" && c.url === "/v1/cards");
ok(mint?.headers.authorization === LIT.key && mint.body.type === "VIRTUAL" && mint.body.spend_limit === 20000 && mint.body.state === "OPEN", "Lithic create body + bare-key auth", mint?.body);
const card1 = r.body.card_id;

r = await call("POST", "/v1/cards/status", { card_id: card1, status: "FROZEN" });
ok(r.status === 200 && r.body.status === "FROZEN" && r.body.provider_synced === "LITHIC", "freeze syncs to Lithic", r.body);
ok(litCalls.some((c) => c.method === "PATCH" && c.url === "/v1/cards/lit_card_1" && c.body.state === "PAUSED"), "Lithic got PATCH state=PAUSED");
r = await call("POST", "/v1/cards/status", { card_id: card1, status: "ACTIVE" });
ok(r.status === 200 && litCalls.some((c) => c.method === "PATCH" && c.body.state === "OPEN"), "unfreeze syncs state=OPEN", r.body);

const card2 = (await call("POST", "/v1/cards", { account_id: L.account_id, cardholder_name: "Lit Holder", pin: "1234", spend_limit_cents: 100 })).body; // lit_card_2: Lithic refuses PATCH
r = await call("POST", "/v1/cards/status", { card_id: card2.card_id, status: "FROZEN" });
ok(r.status === 502, "Lithic refusal → 502", r.body);
ok((await call("GET", `/v1/cards?account_id=${L.account_id}`)).body.data.find((c) => c.card_id === card2.card_id).status === "ACTIVE", "ledger card stays ACTIVE when Lithic refuses");

// ASA decisioning
console.log("— Lithic ASA —");
let x = await asa(auth("t_x", "lit_card_1", 100), { tamper: true });
ok(x.status === 401, "ASA with bad signature rejected");
x = await asa(auth("t_x", "lit_card_1", 100), { ts: Math.floor(Date.now() / 1000) - 3600 });
ok(x.status === 401, "ASA with stale timestamp rejected");
const unsigned = await fetch(BASE + "/webhooks/lithic/asa", { method: "POST", body: JSON.stringify(auth("t_x", "lit_card_1", 100)) });
ok(unsigned.status === 401, "unsigned ASA request rejected");

b0 = await bal(L);
const A1 = auth("t_ok_1", "lit_card_1", 1234);
x = await asa(A1);
ok(x.status === 200 && x.body.result === "APPROVED" && x.body.token === "t_ok_1", "ASA approves a valid authorization", x.body);
ok((await bal(L)) === b0 - 1234, "ASA approval debits the ledger 12.34");
const row = (await transfers()).find((t) => t.external_ref === "t_ok_1");
ok(row && row.status === "APPROVED" && row.mode === "LIVE_LITHIC_ASA" && row.rail === "CARD_LITHIC" && row.card_id === card1 && row.to_account === "MERCHANT:COFFEE SHOP", "ledger row recorded", row);
x = await asa(A1);
ok(x.body.result === "APPROVED" && (await bal(L)) === b0 - 1234, "duplicate delivery: same answer, no second debit");

const nBefore = (await transfers()).length;
x = await asa(auth("t_unknown", "someone_elses_card", 500));
ok(x.status === 200 && x.body.result === "SUSPECTED_FRAUD", "card Tidal did not issue is declined", x.body);
ok((await transfers()).length === nBefore, "foreign card leaves no ledger trace");
x = await asa(auth("t_big", "lit_card_1", 19000));
ok(x.body.result === "VELOCITY_EXCEEDED", "over the card's spend limit → VELOCITY_EXCEEDED", x.body);
const poor = await newAccount("USD", 300, "Poor Holder");
const pc = (await call("POST", "/v1/cards", { account_id: poor.account_id, cardholder_name: "Poor Holder", pin: "1234", spend_limit_cents: 100000 })).body; // lit_card_3
x = await asa(auth("t_poor", pc.external_card_token, 1000));
ok(x.body.result === "INSUFFICIENT_FUNDS", "not enough balance → INSUFFICIENT_FUNDS", x.body);
ok((await bal(poor)) === 300, "declined authorization does not touch the balance");

await call("POST", "/v1/cards/status", { card_id: card1, status: "FROZEN" });
x = await asa(auth("t_frozen", "lit_card_1", 100));
ok(x.body.result === "CARD_PAUSED", "frozen card → CARD_PAUSED", x.body);
await call("POST", "/v1/cards/status", { card_id: card1, status: "ACTIVE" });

b0 = await bal(L);
x = await asa(auth("t_zero", "lit_card_1", 0));
ok(x.body.result === "APPROVED" && (await bal(L)) === b0, "zero-amount verification approved, no debit", x.body);
x = await asa(auth("t_bal", "lit_card_1", 0, { status: "BALANCE_INQUIRY" }));
ok(x.body.result === "APPROVED" && x.body.balance?.available === b0, "balance inquiry returns the ledger balance", x.body);
x = await asa(auth("t_refund", "lit_card_1", 700, { status: "CREDIT_AUTHORIZATION" }));
ok(x.body.result === "APPROVED" && (await bal(L)) === b0, "refund authorization approved, no debit", x.body);

const cadAcct = await newAccount("CAD", 100000, "Cad Card");
const cc = (await call("POST", "/v1/cards", { account_id: cadAcct.account_id, cardholder_name: "Cad Card", pin: "1234", spend_limit_cents: 100000 })).body;
x = await asa(auth("t_cad", cc.external_card_token, 100));
ok(x.body.result === "UNAUTHORIZED_MERCHANT", "USD authorization on a CAD account is declined", x.body);

// events: voided / expired authorizations release the hold
console.log("— Lithic events —");
b0 = await bal(L);
x = await events({ event_type: "card_transaction.updated", token: "t_ok_1", status: "PENDING" });
ok(x.status === 200 && x.body.ignored, "non-final status ignored", x.body);
x = await events({ event_type: "card_transaction.updated", token: "t_ok_1", status: "VOIDED" });
ok(x.status === 200 && x.body.released === 1 && (await bal(L)) === b0 + 1234, "VOIDED releases the hold (+12.34)", x.body);
ok((await transfers()).find((t) => t.external_ref === "t_ok_1").status === "REVERSED", "ledger row REVERSED");
x = await events({ event_type: "card_transaction.updated", token: "t_ok_1", status: "VOIDED" });
ok(x.body.released === 0 && (await bal(L)) === b0 + 1234, "replayed VOIDED does not credit twice");
x = await events({ event_type: "card_transaction.updated", token: "t_ok_1", status: "VOIDED" }, { tamper: true });
ok(x.status === 401, "event webhook with bad signature rejected");
x = await asa(A1);
ok(x.body.result === "APPROVED" && (await bal(L)) === b0 + 1234, "re-delivered ASA for a released auth stays idempotent");

// connection test (read-only) against the same mock
console.log("— Connection test —");
{
  const tr = await fetch(BASE + "/v1/admin/providers/test", { method: "POST", headers: { "Content-Type": "application/json", Authorization: "Bearer " + unlocked.token }, body: JSON.stringify({}) });
  const tb = await tr.json();
  const by = Object.fromEntries(tb.results.map((r) => [r.provider, r]));
  ok(tr.status === 200 && by.lithic.state === "connected" && by.lithic.live_rail === true && by.lithic.environment === "production", "Lithic test: key accepted, ASA on", by.lithic);
  ok(by.vopay.state === "not_configured", "VoPay test: not configured says so", by.vopay);
  ok(!JSON.stringify(tb).includes(LIT.key) && !JSON.stringify(tb).includes(COL.key), "no key appears in the test result");
}

console.log(`\n${pass} passed, ${fail} failed`);
colServer.close();
litServer.close();
process.exit(fail ? 1 : 0);
