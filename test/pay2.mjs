// Pay2.House rail test: runs a local mock of the documented Pay2.House API and drives Tidal against it.
//   1. .dev.vars needs: GATEWAY_API_KEY, UI_LOCK_PIN=123456, PAY2_API_BASE=http://127.0.0.1:8803
//   2. npx wrangler dev   (local D1 migrated)
//   3. TIDAL_URL=http://127.0.0.1:8787 TIDAL_API_KEY=<GATEWAY_API_KEY> PIN=123456 node test/pay2.mjs
// The mock enforces the documented contract: form-encoded POST of sign_token + api_key, sign_token an RS256 JWT
// {iss: key id, iat, data: {…}} signed by the private key, errors returned as HTTP 200 {status, code, msg}.
// It also misbehaves on purpose (see AMOUNTS) to prove the rail never reverses a guess and never resends.
// Nothing here touches the real Pay2.House or real money.
import http from "node:http";
import crypto from "node:crypto";
import { handle as relayHandle } from "../relay/pay2-relay/handler.mjs";

const BASE = (process.env.TIDAL_URL || "http://127.0.0.1:8787").replace(/\/$/, "");
const KEY = process.env.TIDAL_API_KEY;
const PIN = process.env.PIN || "123456";
if (!KEY) throw new Error("TIDAL_API_KEY is required");

const KEY_ID = "kid_test_77";
const API_KEY = "p2_apikey_secret_9876";
const SENDER = "P2U10000001";
const RECIP = "P2U20000002";
const pair = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
const other = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
const PKCS8 = pair.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
const PKCS1 = pair.privateKey.export({ type: "pkcs1", format: "pem" }).toString();
const OTHER = other.privateKey.export({ type: "pkcs8", format: "pem" }).toString();

// ───────── mock Pay2.House ─────────
const st = { wallet: { currency_code: "USD", balance: 1000, delete_flag: 0 }, transfers: [], createCalls: 0, jwtOk: 0, last: null, seq: 0 };
const server = http.createServer((req, res) => {
  let raw = "";
  req.on("data", (c) => (raw += c));
  req.on("end", () => {
    const send = (status, body) => { res.writeHead(status, { "Content-Type": "application/json" }); res.end(JSON.stringify(body)); };
    if (req.url === "/__ctl") {
      const c = JSON.parse(raw);
      if (c.wallet) Object.assign(st.wallet, c.wallet);
      if (c.flip) for (const t of st.transfers) if (t.transaction_number === c.flip.tn) t.transaction_status = c.flip.to;
      if (c.reset) { st.transfers = []; st.createCalls = 0; }
      if ("gate" in c) st.gate = c.gate;
      return send(200, { ok: true, createCalls: st.createCalls, transfers: st.transfers.length });
    }
    if (req.url === "/__state") return send(200, { createCalls: st.createCalls, jwtOk: st.jwtOk, last: st.last, transfers: st.transfers });
    if (st.gate) { res.writeHead(st.gate.status, { "Content-Type": st.gate.json ? "application/json" : "text/html", ...(st.gate.headers || {}) }); return res.end(st.gate.json ? JSON.stringify(st.gate.json) : st.gate.html); }
    const f = Object.fromEntries(new URLSearchParams(raw));
    const fail = (code, msg) => send(200, { status: "error", code, msg });
    if (req.method !== "POST" || !(req.headers["content-type"] || "").startsWith("application/x-www-form-urlencoded")) return send(415, { error: "form POST only" });
    if (f.api_key !== API_KEY) return fail("INVALID_API_KEY", "Invalid or missing API key.");
    const parts = (f.sign_token || "").split(".");
    if (parts.length !== 3) return fail("INVALID_TOKEN", "Invalid or missing signature token.");
    let head, body;
    try { head = JSON.parse(Buffer.from(parts[0], "base64url")); body = JSON.parse(Buffer.from(parts[1], "base64url")); } catch { return fail("SIGNATURE_DECODING_FAILED", "decode"); }
    if (head.alg !== "RS256") return fail("INVALID_SIGNATURE_DATA", "alg");
    const okSig = crypto.createVerify("RSA-SHA256").update(parts[0] + "." + parts[1]).verify(pair.publicKey, Buffer.from(parts[2], "base64url"));
    if (!okSig) return fail("SIGNATURE_VERIFICATION_FAILED", "bad signature");
    if (body.iss !== KEY_ID) return fail("MISMATCHED_SIGNATURE_ISSUER", "iss");
    if (Math.abs(Date.now() / 1000 - body.iat) > 300) return fail("EXPIRED_SIGNATURE", "iat");
    st.jwtOk++;
    const d = body.data || {};
    st.last = { path: req.url, data: d };
    const ok = (extra) => send(200, { status: "success", code: "REQUEST_SUCCESS", ...extra });

    if (req.url === "/api/wallets/details") {
      if (d.account_number !== SENDER) return fail("ACCOUNT_NOT_FOUND", "The specified account was not found.");
      return ok({ account_number: SENDER, name: "Main", currency_code: st.wallet.currency_code, balance: st.wallet.balance, delete_flag: st.wallet.delete_flag });
    }
    if (req.url === "/api/transfers/create") {
      st.createCalls++;
      if (d.sender_account !== SENDER || !/^P2U\d+$/.test(d.recipient_account || "")) return fail("INVALID_ACCOUNT_NUMBER", "Invalid or missing account number.");
      if (typeof d.amount !== "number" || !(d.amount > 0)) return fail("INVALID_AMOUNT", "Invalid amount.");
      if (typeof d.comment !== "string" || !d.comment) return fail("INVALID_COMMENT", "Invalid or missing comment.");
      if (d.amount === 13.13) return fail("INSUFFICIENT_SENDER_BALANCE", "Insufficient balance on the sender account.");
      if (d.amount === 14.14) return send(503, { error: "upstream unavailable" });
      if (d.amount === 18.18) return fail("SOMETHING_NEW", "A code the docs never mentioned");
      const tn = `TN${String(++st.seq).padStart(8, "0")}`;
      const status = d.amount === 19.19 ? "in_processing" : d.amount === 17.17 ? "error" : "confirmed";
      st.transfers.push({ transaction_number: tn, sender_account: d.sender_account, recipient_account: d.recipient_account, amount: d.amount, comment: d.comment, transaction_status: status, transaction_type: "withdrawal", error_message: status === "error" ? "Recipient blocked" : "", currency_code: st.wallet.currency_code });
      if (d.amount === 15.15) { req.socket.destroy(); return; } // processed, but the reply never arrives
      return ok({ transaction_number: tn });
    }
    if (req.url === "/api/transfers/details") {
      const t = st.transfers.find((x) => x.transaction_number === d.transaction_number);
      return t ? ok(t) : fail("TRANSACTION_NOT_FOUND", "Transaction not found in the system.");
    }
    if (req.url === "/api/transfers") {
      const page = Number(d.page || 1), per = Number(d.per_page || 10);
      const all = [...st.transfers].reverse();
      return ok({ count: all.length, transactions: all.slice((page - 1) * per, page * per) });
    }
    return send(404, { error: "no such route" });
  });
});
await new Promise((r) => server.listen(8803, "127.0.0.1", r));

// ───────── optional relay (RELAY=1): the real relay handler, served locally on :8804 in front of the mock ─────────
// Run the whole suite in this mode with PAY2_RELAY_URL=http://127.0.0.1:8804/ and PAY2_RELAY_SECRET in .dev.vars.
const RELAY = process.env.RELAY === "1";
const RELAY_SECRET = "relay-secret-for-tests-0123456789";
const relayCfg = { secret: RELAY_SECRET, upstream: "http://127.0.0.1:8803", timeoutMs: 5000 };
let relayServer = null;
const startRelay = () =>
  new Promise((resolve) => {
    relayServer = http.createServer((q, res) => {
      const chunks = [];
      q.on("data", (c) => chunks.push(c));
      q.on("end", async () => {
        const body = q.method === "GET" || q.method === "HEAD" ? undefined : Buffer.concat(chunks);
        const out = await relayHandle(new Request("http://relay.local" + q.url, { method: q.method, headers: q.headers, body }), relayCfg);
        res.writeHead(out.status, Object.fromEntries(out.headers));
        res.end(await out.text());
      });
    });
    relayServer.listen(8804, "127.0.0.1", resolve);
  });
const stopRelay = () => new Promise((resolve) => { relayServer.closeAllConnections?.(); relayServer.close(resolve); });
if (RELAY) await startRelay();
const ctl = (b) => fetch("http://127.0.0.1:8803/__ctl", { method: "POST", body: JSON.stringify(b) }).then((r) => r.json());
const mockState = () => fetch("http://127.0.0.1:8803/__state").then((r) => r.json());

let pass = 0, fail = 0;
const ok = (c, l, x) => { if (c) { pass++; console.log(`  ✓ ${l}`); } else { fail++; console.log(`  ✗ ${l}`, x !== undefined ? JSON.stringify(x) : ""); } };
const req = async (method, path, { body, headers } = {}) => {
  const r = await fetch(BASE + path, { method, headers: { "Content-Type": "application/json", ...headers }, body: body ? JSON.stringify(body) : undefined });
  const text = await r.text();
  let json = null; try { json = JSON.parse(text); } catch { /* */ }
  return { status: r.status, body: json, text };
};
const api = (m, p, body) => req(m, p, { body, headers: { "X-API-Key": KEY } });
const unlocked = (await req("POST", "/ui/unlock", { body: { pin: PIN } })).body;
if (!unlocked?.token) throw new Error("Console unlock failed");
const con = (m, p, body) => req(m, p, { body, headers: { Authorization: "Bearer " + unlocked.token } });
const idem = (p) => `${p}-${Date.now()}-${Math.random().toString(16).slice(2)}`;
const newAccount = async (currency, fundCents, name) => {
  const a = (await api("POST", "/v1/accounts", { holder_name: name, currency, initial_deposit_cents: fundCents && !liveNow ? fundCents : undefined })).body;
  await api("POST", "/v1/accounts/verify", { account_number: a.account_number, verification_token: a.verification_token });
  if (fundCents && liveNow) await con("POST", "/v1/admin/accounts/fund", { account_number: a.account_number, amount_cents: fundCents, reason: "test funding" });
  return a;
};
const bal = async (a) => (await api("GET", `/v1/accounts/${a.account_id}`)).body.balance_cents;
const row = async (id) => (await api("GET", "/v1/transfers?limit=1000")).body.data.find((t) => t.transfer_id === id);
const pay = (a, to, amount, extra = {}) => api("POST", "/v1/transfers", { idempotency_key: idem("p2"), from_account_number: a.account_number, rail: "PAY2", recipient: to, recipient_name: "Pat", amount_cents: amount, ...extra });
let liveNow = false;

console.log(`Pay2.House rail test → ${BASE} (mock on :8803)`);
let r = await req("GET", "/health");
ok(r.body.rails.pay2.available === false && r.body.rails.pay2.mode === "NOT_CONFIGURED", "health: Pay2 reports OFF until it is switched on", r.body.rails.pay2);

const A = await newAccount("USD", 100000, "Pay Two");
r = await pay(A, RECIP, 1000);
ok(r.status === 503 && /not switched on/i.test(r.text), "sending before it is switched on is refused, not simulated", r.body);
ok((await bal(A)) === 100000, "nothing debited by the refused attempt");

// ── credentials via the console
r = await con("POST", "/v1/admin/providers", { values: { PAY2_ACCOUNT_NUMBER: "12345" } });
ok(r.status === 422 && r.body.detail.problems.PAY2_ACCOUNT_NUMBER, "account number must look like P2U…", r.body);
r = await con("POST", "/v1/admin/providers", { values: { PAY2_PRIVATE_KEY: "not a key" } });
ok(r.status === 422 && r.body.detail.problems.PAY2_PRIVATE_KEY, "private key must be a PEM", r.body);
r = await con("POST", "/v1/admin/providers", { values: { PAY2_PRIVATE_KEY: "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n" + "A".repeat(200) + "\n-----END RSA PRIVATE KEY-----" } });
ok(r.status === 422 && /passphrase/.test(JSON.stringify(r.body)), "passphrase-protected keys are rejected with the reason");

r = await con("POST", "/v1/admin/providers/test", { provider: "pay2" });
ok(r.body.results[0].state === "not_configured" && /PAY2_KEY_ID/.test(r.body.results[0].detail), "test before pasting says what is missing", r.body);

r = await con("POST", "/v1/admin/providers", { values: { PAY2_KEY_ID: KEY_ID, PAY2_API_KEY: API_KEY, PAY2_PRIVATE_KEY: PKCS8, PAY2_ACCOUNT_NUMBER: SENDER } });
ok(r.status === 200 && r.body.saved.length === 4, "all four Pay2.House values saved", r.body);
ok(!r.text.includes(API_KEY) && !r.text.includes("BEGIN"), "save response does not echo the key or the PEM");
r = await con("GET", "/v1/admin/providers");
const pf = Object.fromEntries(r.body.fields.map((f) => [f.name, f]));
ok(pf.PAY2_PRIVATE_KEY.multiline === true && pf.PAY2_PRIVATE_KEY.hint === "saved" && !r.text.includes("BEGIN") && !r.text.includes(API_KEY), "listing shows the PEM field is saved, never its content", pf.PAY2_PRIVATE_KEY);
r = await req("GET", "/health");
ok(r.body.rails.pay2.mode === "LIVE_PAY2" && r.body.config.funding_locked === true && !r.text.includes(API_KEY), "pasting the values flips Pay2 to LIVE and locks funding");
liveNow = true;

r = await con("POST", "/v1/admin/providers/test", { provider: "pay2" });
let t = r.body.results[0];
ok(r.status === 200 && t.state === "connected" && t.live_rail === true && /P2U10000001/.test(t.detail) && /USD/.test(t.detail), "Test connection: key + signature accepted, account and currency shown", t);

// A 403 that carries Pay2.House's own JSON error must be reported as that error, never relabelled as a firewall.
await ctl({ gate: { status: 403, json: { status: "error", code: "SUBSCRIPTION_REQUIRED", msg: "Subscription fee is unpaid." } } });
r = await con("POST", "/v1/admin/providers/test", { provider: "pay2" });
t = r.body.results[0];
ok(t.state === "error" && /SUBSCRIPTION_REQUIRED/.test(t.detail) && /Subscription fee is unpaid/.test(t.detail) && !/firewall/i.test(t.detail), "a 403 with Pay2.House's own message shows that message", t);
// A 403 firewall page (no JSON) is reported as a block, with the Ray ID so Pay2.House support can find it.
await ctl({ gate: { status: 403, html: "<html>Attention Required</html>", headers: { "cf-ray": "abc123def-IAD", "cf-mitigated": "challenge" } } });
r = await con("POST", "/v1/admin/providers/test", { provider: "pay2" });
t = r.body.results[0];
ok(t.state === "rejected" && /abc123def-IAD/.test(t.detail) && /challenge/.test(t.detail) && /Cloudflare Workers|your relay host/.test(t.detail), "a 403 firewall page is reported with its Ray ID", t);
ok(!/Attention Required/.test(r.text), "the firewall page body is not echoed");
await ctl({ gate: null });
r = await con("POST", "/v1/admin/providers/test", { provider: "pay2" });
ok(r.body.results[0].state === "connected", "back to connected once the gate is lifted", r.body.results[0]);
ok((await mockState()).jwtOk >= 1 && !r.text.includes(API_KEY) && !r.text.includes("BEGIN"), "mock verified the RS256 JWT; result has no key or PEM");
ok(/balance: 1000\.00 USD/.test(r.body.results[0].detail), "Test connection shows the real wallet balance (read-only)", r.body.results[0]);
r = await api("POST", "/v1/admin/providers/test", {});
ok(r.status === 403, "API-key callers cannot run connection tests");

// ── a normal transfer
let before = await bal(A);
r = await pay(A, RECIP.toLowerCase(), 1250, { memo: "invoice 42" });
const t1 = r.body;
ok(r.status === 201 && t1.status === "SETTLED" && t1.mode === "LIVE_PAY2" && /^TN\d+$/.test(t1.ref) && t1.simulated === false, "transfer accepted and confirmed → SETTLED", r.body);
ok((await bal(A)) === before - 1250, "ledger debited exactly once");
const ms = await mockState();
const created = ms.transfers.find((x) => x.transaction_number === t1.ref);
ok(created && created.sender_account === SENDER && created.recipient_account === RECIP && created.amount === 12.5 && created.comment.startsWith(t1.transfer_id) && created.comment.includes("invoice 42"), "Pay2 received sender, recipient, amount 12.5 and a comment starting with our transfer id", created);

// replay of the same idempotency key never resends
const key1 = idem("replay");
r = await pay(A, RECIP, 700, { idempotency_key: key1 });
const calls0 = (await mockState()).createCalls;
const r2 = await pay(A, RECIP, 700, { idempotency_key: key1 });
ok(r.status === 201 && r2.body.deduplicated === true && (await mockState()).createCalls === calls0, "same idempotency key → deduplicated, Pay2 not called again");

// ── accepted but still processing, then confirmed by a check
before = await bal(A);
r = await pay(A, RECIP, 1919);
const tp = r.body;
ok(r.status === 201 && tp.status === "TRANSMITTED" && tp.provider_status === "in_processing", "still processing → TRANSMITTED", r.body);
await ctl({ flip: { tn: tp.ref, to: "confirmed" } });
r = await api("POST", "/v1/admin/pay2/reconcile", {});
ok(r.status === 200 && r.body.settled === 1 && (await row(tp.transfer_id)).status === "SETTLED", "Check pending transfers: confirmed → SETTLED", r.body);
ok((await bal(A)) === before - 1919, "balance unchanged by the check");

// ── definite refusal reverses
before = await bal(A);
r = await pay(A, RECIP, 1313);
ok(r.status === 502 && r.body.detail.provider_code === "INSUFFICIENT_SENDER_BALANCE", "documented refusal → 502 with the provider code", r.body);
ok((await bal(A)) === before, "refusal reverses the debit");
const refused = (await api("GET", "/v1/transfers?limit=1000")).body.data.find((x) => x.status === "FAILED" && x.amount_cents === 1313);
ok(refused && refused.mode === "LIVE_PAY2", "the refused transfer is recorded FAILED");

// ── accepted, then Pay2 says error
before = await bal(A);
r = await pay(A, RECIP, 1717);
ok(r.status === 502 && /then failed it/.test(JSON.stringify(r.body)), "accepted then failed by Pay2 → refused to the caller", r.body);
ok((await bal(A)) === before, "…and the debit is reversed");

// ── 503: outcome unknown → held, never reversed, never resent
before = await bal(A);
const key503 = idem("held");
r = await pay(A, RECIP, 1414, { idempotency_key: key503 });
const held = r.body;
ok(r.status === 202 && held.status === "PENDING" && held.funds_held === true, "HTTP 503 → PENDING, funds held", r.body);
ok((await bal(A)) === before - 1414, "funds stay debited while the outcome is unknown");
const calls1 = (await mockState()).createCalls;
r = await pay(A, RECIP, 1414, { idempotency_key: key503 });
ok(r.body.deduplicated === true && (await mockState()).createCalls === calls1, "retrying the same key does not resend");
r = await api("POST", "/v1/admin/pay2/reconcile", {});
ok(r.body.unresolved.length === 1 && r.body.unresolved[0].transfer_id === held.transfer_id && (await row(held.transfer_id)).status === "PENDING" && (await bal(A)) === before - 1414, "reconcile cannot find it → stays held for the operator (nothing reversed)", r.body);

// operator resolves it
r = await api("POST", "/v1/admin/transfers/resolve", { transfer_id: held.transfer_id, outcome: "FAILED", reason: "checked dashboard" });
ok(r.status === 403, "API-key callers cannot resolve held transfers");
r = await con("POST", "/v1/admin/transfers/resolve", { transfer_id: held.transfer_id, outcome: "FAILED" });
ok(r.status === 422, "resolving needs a reason");
r = await con("POST", "/v1/admin/transfers/resolve", { transfer_id: held.transfer_id, outcome: "FAILED", reason: "not in the Pay2 dashboard" });
ok(r.status === 200 && r.body.credited_back === true && (await bal(A)) === before, "operator FAILED → credited back", r.body);
r = await con("POST", "/v1/admin/transfers/resolve", { transfer_id: held.transfer_id, outcome: "FAILED", reason: "again" });
ok(r.status === 409 && (await bal(A)) === before, "resolving twice cannot credit twice", r.body);
const hr = await row(held.transfer_id);
ok(hr.status === "FAILED" && /resolved FAILED by operator/.test(hr.memo || ""), "resolution is written on the ledger row", hr);

// ── lost reply: Pay2 processed it, we never saw the answer
before = await bal(A);
r = await pay(A, RECIP, 1515);
const lost = r.body;
ok(r.status === 202 && lost.status === "PENDING", "lost reply → PENDING", r.body);
const calls2 = (await mockState()).createCalls;
r = await api("POST", "/v1/admin/pay2/reconcile", {});
const lrow = await row(lost.transfer_id);
ok(r.body.adopted === 1 && r.body.settled === 1 && lrow.status === "SETTLED" && /^TN\d+$/.test(lrow.external_ref || ""), "reconcile finds it in the history by our transfer id and settles it", { r: r.body, lrow });
ok((await mockState()).createCalls === calls2 && (await bal(A)) === before - 1515, "found, not resent: debited once, no second create");

// ── unknown error code: not a refusal
before = await bal(A);
r = await pay(A, RECIP, 1818);
ok(r.status === 202 && r.body.status === "PENDING" && (await bal(A)) === before - 1818, "an unrecognised failure code is treated as unknown (held), not as a refusal", r.body);
await con("POST", "/v1/admin/transfers/resolve", { transfer_id: r.body.transfer_id, outcome: "FAILED", reason: "mock cleanup" });

// ── checks before any debit
before = await bal(A);
let c0 = (await mockState()).createCalls;
r = await pay(A, "ABC", 500);
ok(r.status === 422 && /P2U/.test(r.text), "malformed recipient refused", r.body);
r = await pay(A, SENDER, 500);
ok(r.status === 422, "cannot send to the sending account");
await ctl({ wallet: { currency_code: "EUR" } });
r = await pay(A, RECIP, 500);
ok(r.status === 422 && /Currency mismatch/.test(r.text), "ledger USD vs Pay2 EUR account → refused before debit", r.body);
await ctl({ wallet: { currency_code: "USD", balance: 3 } });
r = await pay(A, RECIP, 500);
ok(r.status === 422 && /enough balance/.test(r.text), "Pay2 account too low → refused before debit", r.body);
await ctl({ wallet: { balance: 1000, delete_flag: 1 } });
r = await pay(A, RECIP, 500);
ok(r.status === 409, "deleted Pay2 account → refused before debit", r.body);
await ctl({ wallet: { delete_flag: 0 } });
ok((await bal(A)) === before && (await mockState()).createCalls === c0, "none of those debited anything or called create");
const C = await newAccount("CAD", 50000, "Cad Holder");
r = await pay(C, RECIP, 500);
ok(r.status === 422 && /Currency mismatch/.test(r.text), "CAD ledger account cannot use a USD Pay2 account");

// ── PKCS#1 key works too
r = await con("POST", "/v1/admin/providers", { values: { PAY2_PRIVATE_KEY: PKCS1 } });
ok(r.status === 200, "classic RSA (PKCS#1) PEM accepted");
r = await con("POST", "/v1/admin/providers/test", { provider: "pay2" });
ok(r.body.results[0].state === "connected", "PKCS#1 key signs correctly (wrapped to PKCS#8)", r.body.results[0]);
r = await pay(A, RECIP, 300);
ok(r.status === 201 && r.body.status === "SETTLED", "transfer works with the PKCS#1 key");

// ── wrong credentials are reported, not guessed
r = await con("POST", "/v1/admin/providers", { values: { PAY2_PRIVATE_KEY: OTHER } });
r = await con("POST", "/v1/admin/providers/test", { provider: "pay2" });
ok(r.body.results[0].state === "rejected" && /SIGNATURE_VERIFICATION_FAILED/.test(r.body.results[0].detail), "private key from another pair → REJECTED with the code", r.body.results[0]);
before = await bal(A);
r = await pay(A, RECIP, 400);
ok(r.status === 502 && (await bal(A)) === before, "…and a transfer is refused with nothing debited", r.body);
await con("POST", "/v1/admin/providers", { values: { PAY2_PRIVATE_KEY: PKCS8, PAY2_API_KEY: "wrong_api_key_123" } });
r = await con("POST", "/v1/admin/providers/test", { provider: "pay2" });
ok(r.body.results[0].state === "rejected" && /INVALID_API_KEY/.test(r.body.results[0].detail), "wrong API key → REJECTED", r.body.results[0]);
await con("POST", "/v1/admin/providers", { values: { PAY2_API_KEY: API_KEY, PAY2_ACCOUNT_NUMBER: "P2U99999999" } });
r = await con("POST", "/v1/admin/providers/test", { provider: "pay2" });
ok(r.body.results[0].state === "error" && /no account P2U99999999/.test(r.body.results[0].detail), "unknown sending account → clear PROBLEM", r.body.results[0]);
await con("POST", "/v1/admin/providers", { values: { PAY2_ACCOUNT_NUMBER: SENDER } });
r = await con("POST", "/v1/admin/providers/test", {});
ok(r.body.results.find((x) => x.provider === "pay2").state === "connected", "restored credentials connect again");

// ── relay (only when the suite runs with RELAY=1: every Pay2.House call above already went through it)
if (RELAY) {
  console.log("\n— relay —");
  const raw = async (headers, body, method = "POST") => {
    const x = await fetch("http://127.0.0.1:8804/", { method, headers, body });
    return { status: x.status, text: await x.text() };
  };
  const tok = { "x-relay-token": RELAY_SECRET, "Content-Type": "application/json" };
  const goodForm = new URLSearchParams({ sign_token: "a.b.c", api_key: "x" }).toString();
  const call = (o, h = tok) => raw(h, typeof o === "string" ? o : JSON.stringify(o));
  let x = await call({ path: "/api/wallets/details", form: goodForm }, { "Content-Type": "application/json" });
  ok(x.status === 401, "relay: no token → 401", x);
  x = await call({ path: "/api/wallets/details", form: goodForm }, { ...tok, "x-relay-token": "wrong-token-wrong-token-wrong-token" });
  ok(x.status === 401, "relay: wrong token → 401", x);
  x = await raw(tok, undefined, "GET");
  ok(x.status === 405, "relay: GET → 405", x);
  x = await call({ path: "/api/cards/details", form: goodForm });
  ok(x.status === 400 && /path_not_allowed/.test(x.text), "relay: only the four API paths Tidal uses are forwarded", x);
  x = await call({ path: "https://evil.example/api/wallets", form: goodForm });
  ok(x.status === 400, "relay: it cannot be pointed at another host", x);
  x = await call({ path: "/api/wallets/details", form: goodForm + "&extra=1" });
  ok(x.status === 400 && /form_not_allowed/.test(x.text), "relay: extra form fields are refused", x);
  x = await call({ path: "/api/wallets/details", form: "sign_token=a.b.c" });
  ok(x.status === 400, "relay: a form without api_key is refused", x);
  x = await call("not json");
  ok(x.status === 400, "relay: non-JSON body → 400", x);
  x = await call({ path: "/api/wallets/details", form: "sign_token=" + "a".repeat(9000) + "&api_key=x" });
  ok(x.status === 413, "relay: oversized request → 413", x);
  x = await call({ path: "/api/wallets/details", form: goodForm });
  const env2 = (() => { try { return JSON.parse(x.text); } catch { return {}; } })();
  ok(x.status === 200 && env2.relay === "tidal-pay2/1" && env2.upstream_status === 200 && /INVALID_API_KEY/.test(env2.text), "relay: a valid call is forwarded and the upstream answer returned as is", x);
  const savedSecret = relayCfg.secret;
  relayCfg.secret = "";
  x = await call({ path: "/api/wallets/details", form: goodForm });
  ok(x.status === 503, "relay: with no secret configured it refuses everything", x);
  relayCfg.secret = savedSecret;

  // Tidal's side: relay refuses (its secret was rotated) → nothing was sent upstream, nothing debited
  relayCfg.secret = "rotated-relay-secret-rotated-123456";
  before = await bal(A);
  const calls0 = (await mockState()).createCalls;
  r = await con("POST", "/v1/admin/providers/test", { provider: "pay2" });
  ok(r.body.results[0].state === "error" && /relay refused/i.test(r.body.results[0].detail) && /nothing was sent/.test(r.body.results[0].detail), "Tidal: relay token mismatch is reported as the relay refusing", r.body.results[0]);
  r = await pay(A, RECIP, 100);
  ok(r.status === 502 && (await bal(A)) === before && (await mockState()).createCalls === calls0, "Tidal: relay refusal → nothing debited, nothing sent to Pay2.House", r.body);
  relayCfg.secret = savedSecret;

  // relay down → unknown, nothing debited (the wallet lookup comes first)
  await stopRelay();
  r = await con("POST", "/v1/admin/providers/test", { provider: "pay2" });
  ok(r.body.results[0].state === "offline", "Tidal: relay not answering → NO ANSWER", r.body.results[0]);
  r = await pay(A, RECIP, 100);
  ok(r.status === 502 && (await bal(A)) === before && (await mockState()).createCalls === calls0, "Tidal: relay down → nothing debited, nothing sent", r.body);
  await startRelay();
  r = await con("POST", "/v1/admin/providers/test", { provider: "pay2" });
  ok(r.body.results[0].state === "connected" && /relay/.test(r.body.results[0].detail), "Tidal: relay back → connected, and says it is using the relay", r.body.results[0]);
  r = await pay(A, RECIP, 100);
  ok(r.status === 201 && r.body.status === "SETTLED", "Tidal: transfer through the relay settles", r.body);
}

// ── cleanup: clearing drops the rail
r = await con("POST", "/v1/admin/providers/clear", { names: ["PAY2_PRIVATE_KEY"] });
r = await req("GET", "/health");
ok(r.body.rails.pay2.available === false, "clearing a credential switches the rail off again");
r = await pay(A, RECIP, 100);
ok(r.status === 503, "…and transfers are refused");
await con("POST", "/v1/admin/providers/clear", { names: ["PAY2_KEY_ID", "PAY2_API_KEY", "PAY2_ACCOUNT_NUMBER"] });

console.log(`\n${pass} passed, ${fail} failed`);
server.close();
relayServer?.close();
process.exit(fail ? 1 : 0);
