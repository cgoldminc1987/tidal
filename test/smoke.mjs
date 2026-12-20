// End-to-end smoke test for Tidal.
//   TIDAL_URL=http://127.0.0.1:8787 TIDAL_API_KEY=sk_live_... node test/smoke.mjs
// Creates test accounts/cards/transfers — run it against a local `wrangler dev`
// or a staging deploy, not a production ledger you care about.
const BASE = (process.env.TIDAL_URL || "http://127.0.0.1:8787").replace(/\/$/, "");
const KEY = process.env.TIDAL_API_KEY;
if (!KEY) throw new Error("TIDAL_API_KEY is required");

let pass = 0, fail = 0;
const ok = (cond, label, extra) => {
  if (cond) { pass++; console.log(`  ✓ ${label}`); }
  else { fail++; console.log(`  ✗ ${label}`, extra !== undefined ? JSON.stringify(extra) : ""); }
};
async function call(method, path, body, key = KEY) {
  const r = await fetch(BASE + path, { method, headers: { "Content-Type": "application/json", ...(key ? { "X-API-Key": key } : {}) }, body: body ? JSON.stringify(body) : undefined });
  const ct = r.headers.get("content-type") || "";
  return { status: r.status, headers: r.headers, body: ct.includes("json") ? await r.json() : await r.text() };
}
const idem = (p) => `${p}-${Date.now()}-${Math.random().toString(16).slice(2)}`;

console.log(`Smoke test → ${BASE}`);

let r = await call("GET", "/health");
ok(r.status === 200 && r.body.status === "ok", "health ok", r.body);
ok(r.headers.get("x-aegis-host") && r.headers.get("strict-transport-security"), "edge-guard headers present");

r = await call("GET", "/v1/accounts", null, "sk_live_wrong");
ok(r.status === 401, "bad API key → 401");
r = await call("GET", "/v1/accounts", null, null);
ok(r.status === 401, "no API key → 401");

r = await call("POST", "/v1/accounts", { holder_name: "x" });
ok(r.status === 422, "validation: holder_name min_length → 422", r.body);

const A = (await call("POST", "/v1/accounts", { holder_name: "Alpha Treasury", initial_deposit_cents: 500000 })).body;
const B = (await call("POST", "/v1/accounts", { holder_name: "Bravo Ops", initial_deposit_cents: 0 })).body;
ok(A.account_number?.length === 7 && A.eft_routing_number === "099900012", "account A created with routing 0+III+TTTTT", A);
ok(A.status === "UNVERIFIED" && A.verification_token, "account starts UNVERIFIED with token");

r = await call("POST", "/v1/cards", { account_id: A.account_id, cardholder_name: "Alpha Treasury", pin: "1234" });
ok(r.status === 409, "cannot issue card on UNVERIFIED account");

r = await call("POST", "/v1/accounts/verify", { account_number: A.account_number, verification_token: "vt_wrong" });
ok(r.status === 403, "wrong verification token → 403");
for (const x of [A, B]) {
  r = await call("POST", "/v1/accounts/verify", { account_number: x.account_number, verification_token: x.verification_token });
  ok(r.status === 200 && r.body.status === "VERIFIED", `verify ${x.holder_name}`);
}

r = await call("POST", "/v1/payment-methods", { account_id: A.account_id, method_type: "EFT_MANDATE", label: "Payroll", raw_identifier: "999-00012-7654321" });
ok(r.status === 201 && r.body.last4 === "4321", "host payment method (last4 only)", r.body);

const card = (await call("POST", "/v1/cards", { account_id: A.account_id, cardholder_name: "Alpha Treasury", pin: "1234", spend_limit_cents: 200000 })).body;
ok(/^499988\d{10}$/.test(card.pan) && card.simulated === true && card.mode === "AEGIS_PROGRAM_CORE", "card issued (simulated, BIN 499988)", card);

const auth = { pan: card.pan, exp_month: card.exp_month, exp_year: card.exp_year, cvc: card.cvc, amount_cents: 12550, merchant_name: "COFFEE CO" };
const k1 = idem("auth");
r = await call("POST", "/v1/auth/jit", { ...auth, idempotency_key: k1, pin: "1234" });
ok(r.status === 200 && r.body.approved && r.body.available_balance_cents === 487450, "JIT auth approved, balance debited", r.body);
r = await call("POST", "/v1/auth/jit", { ...auth, idempotency_key: k1, pin: "1234" });
ok(r.status === 200 && r.body.deduplicated === true, "JIT auth idempotent replay");
r = await call("POST", "/v1/auth/jit", { ...auth, cvc: card.cvc === "000" ? "001" : "000", idempotency_key: idem("auth") });
ok(r.status === 402 && r.body.decline_reason === "CVC_MISMATCH", "wrong CVC declined", r.body);
r = await call("POST", "/v1/auth/jit", { ...auth, pin: "9999", idempotency_key: idem("auth") });
ok(r.status === 402 && r.body.decline_reason === "PIN_MISMATCH", "wrong PIN declined");
r = await call("POST", "/v1/auth/jit", { ...auth, amount_cents: 200000, idempotency_key: idem("auth") });
ok(r.status === 402 && r.body.decline_reason === "SPEND_LIMIT_EXCEEDED", "spend limit enforced", r.body);
await call("POST", "/v1/cards/status", { card_id: card.card_id, status: "FROZEN" });
r = await call("POST", "/v1/auth/jit", { ...auth, idempotency_key: idem("auth") });
ok(r.status === 402 && r.body.decline_reason === "CARD_FROZEN", "frozen card declined");
await call("POST", "/v1/cards/status", { card_id: card.card_id, status: "ACTIVE" });

r = await call("POST", "/v1/transfers", { idempotency_key: idem("int"), from_account_number: A.account_number, rail: "INTERNAL_INSTANT", recipient: B.account_number, amount_cents: 30000 });
ok(r.status === 201 && r.body.status === "SETTLED", "INTERNAL_INSTANT settled", r.body);
r = await call("POST", "/v1/transfers", { idempotency_key: idem("ia"), from_account_number: A.account_number, rail: "INTERAC_ETRANSFER", recipient: "payee@example.com", recipient_name: "Pat Payee", amount_cents: 5000 });
ok(r.status === 201 && r.body.status === "SIMULATED" && r.body.simulated === true, "INTERAC simulated (no VoPay keys)", r.body);
r = await call("POST", "/v1/transfers", { idempotency_key: idem("eft"), from_account_number: A.account_number, rail: "BANK_EFT", recipient: `999-00012-${B.account_number}`, amount_cents: 2000 });
ok(r.status === 201 && r.body.status === "SETTLED" && r.body.mode === "INTERNAL_LEDGER", "BANK_EFT to on-ledger account settles internally", r.body);
r = await call("POST", "/v1/transfers", { idempotency_key: idem("eft"), from_account_number: A.account_number, rail: "BANK_EFT", recipient: "004-12345-9876543", amount_cents: 1000 });
ok(r.status === 201 && r.body.status === "SIMULATED", "BANK_EFT external simulated", r.body);
r = await call("POST", "/v1/transfers", { idempotency_key: idem("big"), from_account_number: B.account_number, rail: "INTERNAL_INSTANT", recipient: A.account_number, amount_cents: 99999999 });
ok(r.status === 402, "insufficient funds → 402", r.body);

const a = (await call("GET", `/v1/accounts/${A.account_id}`)).body;
const b = (await call("GET", `/v1/accounts/${B.account_id}`)).body;
ok(a.balance_cents === 500000 - 12550 - 30000 - 5000 - 2000 - 1000, `A balance ${a.balance_cents}`);
ok(b.balance_cents === 30000 + 2000, `B balance ${b.balance_cents}`);

const C = (await call("POST", "/v1/accounts", { holder_name: "Charlie Large", initial_deposit_cents: 1500000 })).body;
await call("POST", "/v1/accounts/verify", { account_number: C.account_number, verification_token: C.verification_token });
r = await call("POST", "/v1/transfers", { idempotency_key: idem("fin"), from_account_number: C.account_number, rail: "INTERNAL_INSTANT", recipient: A.account_number, amount_cents: 100 });
ok(r.body.fintrac_flag === 1, "FINTRAC flag when ≥ $10,000 within 24h", r.body);

r = await call("GET", "/v1/ledger/export.csv");
ok(r.status === 200 && String(r.body).startsWith("transfer_id,") && String(r.body).includes("CARD_JIT"), "CSV export");
r = await call("GET", "/v1/ledger/export.csv?fintrac=1");
ok(r.status === 200 && String(r.body).split("\r\n").filter(Boolean).length >= 2, "FINTRAC-only CSV export");

r = await call("POST", "/v1/admin/api-key/rotate", {});
ok(r.status === 403, "API key rotation blocked for API-key callers (console only)");

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
