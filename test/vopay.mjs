// VoPay rail test: runs a local mock of the VoPay API v2 and drives Tidal against it.
//   1. Put these in .dev.vars:  GATEWAY_API_KEY, UI_LOCK_PIN, VOPAY_ACCOUNT_ID=acct_test,
//      VOPAY_API_KEY=key_test, VOPAY_SHARED_SECRET=secret_test, VOPAY_API_BASE=http://127.0.0.1:8799
//   2. npx wrangler dev   (local D1 migrated)
//   3. TIDAL_URL=http://127.0.0.1:8787 TIDAL_API_KEY=<GATEWAY_API_KEY> PIN=<UI_LOCK_PIN> node test/vopay.mjs
// The mock enforces the documented VoPay contract: form-encoded POST, AccountID/Key present,
// Signature = sha1(apiKey + sharedSecret + UTC date), required fields per endpoint.
import http from "node:http";
import crypto from "node:crypto";

const BASE = (process.env.TIDAL_URL || "http://127.0.0.1:8787").replace(/\/$/, "");
const KEY = process.env.TIDAL_API_KEY;
if (!KEY) throw new Error("TIDAL_API_KEY is required");
const MOCK = { account: "acct_test", key: "key_test", secret: "secret_test", port: 8799 };

const calls = [];
let balanceGetAllowed = true;
const server = http.createServer((req, res) => {
  let raw = "";
  req.on("data", (c) => (raw += c));
  req.on("end", () => {
    const f = Object.fromEntries(new URLSearchParams(raw));
    const path = req.url.replace(/^\/api\/v2\//, "");
    calls.push({ path, f, method: req.method, ctype: req.headers["content-type"] });
    const reply = (status, body) => { res.writeHead(status, { "Content-Type": "application/json" }); res.end(JSON.stringify(body)); };
    const sig = crypto.createHash("sha1").update(MOCK.key + MOCK.secret + new Date().toISOString().slice(0, 10)).digest("hex");
    if (path.split("?")[0] === "account/balance") {
      // documented as GET + query string; some deployments only take POST: the probe must cope with both
      if (req.method === "GET" && !balanceGetAllowed) return reply(405, { Success: false, ErrorMessage: "POST only" });
      const g = req.method === "GET" ? Object.fromEntries(new URL(req.url, "http://x").searchParams) : f;
      if (g.AccountID !== MOCK.account || g.Key !== MOCK.key || g.Signature !== sig) return reply(200, { Success: false, ErrorMessage: "Invalid signature" });
      return reply(200, { Success: true, ErrorMessage: "", AccountBalance: "424242.42", AvailableFunds: "424242.42", Currency: "CAD" });
    }
    if (req.method !== "POST") return reply(405, { Success: false, ErrorMessage: "POST only" });
    if (f.AccountID !== MOCK.account || f.Key !== MOCK.key || f.Signature !== sig) return reply(200, { Success: false, ErrorMessage: "Invalid signature" });
    const need = path === "interac/bulk-payout"
      ? ["Amount", "RecipientName", "Question", "Answer"]
      : path === "eft/withdraw"
        ? ["Amount", "FinancialInstitutionNumber", "BranchTransitNumber", "AccountNumber"]
        : null;
    if (!need) return reply(404, { Success: false, ErrorMessage: "Unknown endpoint" });
    const missing = need.filter((k) => !f[k]);
    if (missing.length) return reply(200, { Success: false, ErrorMessage: `Missing: ${missing.join(",")}` });
    if (path === "interac/bulk-payout" && !(f.EmailAddress || f.PhoneNumber)) return reply(200, { Success: false, ErrorMessage: "EmailAddress or PhoneNumber required" });
    if (path === "eft/withdraw" && !(f.FirstName && f.LastName) && !f.CompanyName) return reply(200, { Success: false, ErrorMessage: "Name required" });
    if (f.Amount === "13.13") return reply(200, { Success: false, ErrorMessage: "Insufficient VoPay balance" });
    if (f.Amount === "14.14") return reply(503, { error: "upstream unavailable" });
    reply(200, { Success: true, ErrorMessage: "", TransactionID: 9000 + calls.length, TransactionStatus: "requested" });
  });
});
await new Promise((r) => server.listen(MOCK.port, "127.0.0.1", r));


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

console.log(`VoPay rail test → ${BASE} (mock VoPay on :${MOCK.port})`);
let r = await call("GET", "/health");
ok(r.body.rails.interac.mode === "LIVE_VOPAY_INTERAC" && r.body.rails.bank_eft.mode === "LIVE_VOPAY_EFT", "health: Interac + EFT report LIVE", r.body.rails);

const A = (await call("POST", "/v1/accounts", { holder_name: "Vo Pay" })).body;
await call("POST", "/v1/accounts/verify", { account_number: A.account_number, verification_token: A.verification_token });
await fund(A.account_number, 100000);
const bal = async () => (await call("GET", `/v1/accounts/${A.account_id}`)).body.balance_cents;

// Interac success
r = await call("POST", "/v1/transfers", { idempotency_key: idem("i1"), from_account_number: A.account_number, rail: "INTERAC_ETRANSFER", recipient: "pat@example.com", recipient_name: "Pat Payee", amount_cents: 2500, security_question: "Pet", security_answer: "Rex" });
ok(r.status === 201 && r.body.status === "TRANSMITTED" && r.body.mode === "LIVE_VOPAY_INTERAC" && r.body.ref, "Interac e-Transfer transmitted", r.body);
const ic = calls.find((c) => c.path === "interac/bulk-payout");
ok(ic && ic.ctype.includes("x-www-form-urlencoded") && ic.f.Amount === "25.00" && ic.f.Currency === "CAD" && ic.f.EmailAddress === "pat@example.com" && ic.f.Question === "Pet" && ic.f.Answer === "Rex" && ic.f.RecipientName === "Pat Payee", "Interac request fields + signature accepted by mock", ic?.f);
ok((await bal()) === 97500, "balance debited 25.00");

// EFT success: person name → First/Last
r = await call("POST", "/v1/transfers", { idempotency_key: idem("e1"), from_account_number: A.account_number, rail: "BANK_EFT", recipient: "004-12345-9876543", recipient_name: "Jane Q Doe", amount_cents: 4000, memo: "Invoice 17" });
ok(r.status === 201 && r.body.status === "TRANSMITTED" && r.body.mode === "LIVE_VOPAY_EFT", "bank EFT transmitted", r.body);
const ec = calls.filter((c) => c.path === "eft/withdraw")[0];
ok(ec && ec.f.FirstName === "Jane" && ec.f.LastName === "Q Doe" && !ec.f.CompanyName && ec.f.FinancialInstitutionNumber === "004" && ec.f.BranchTransitNumber === "12345" && ec.f.AccountNumber === "9876543" && ec.f.Notes === "Invoice 17" && ec.f.Amount === "40.00", "EFT request fields (person → FirstName/LastName)", ec?.f);

// EFT to a business → CompanyName
r = await call("POST", "/v1/transfers", { idempotency_key: idem("e2"), from_account_number: A.account_number, rail: "BANK_EFT", recipient: "003-54321-1112223", recipient_name: "Acme Supplies Ltd", amount_cents: 1000 });
const ec2 = calls.filter((c) => c.path === "eft/withdraw")[1];
ok(r.status === 201 && ec2 && ec2.f.CompanyName === "Acme Supplies Ltd" && !ec2.f.FirstName, "EFT to a company → CompanyName", ec2?.f);
const before = await bal();
ok(before === 100000 - 2500 - 4000 - 1000, `balance after 3 live payouts = ${before}`);

// Explicit refusal → reversed
r = await call("POST", "/v1/transfers", { idempotency_key: idem("x1"), from_account_number: A.account_number, rail: "BANK_EFT", recipient: "004-12345-9876543", recipient_name: "Jane Doe", amount_cents: 1313 });
ok(r.status === 502 && JSON.stringify(r.body).includes("Insufficient VoPay balance"), "VoPay refusal → 502 with provider message", r.body);
ok((await bal()) === before, "refusal reversed: balance unchanged");
const failed = (await call("GET", `/v1/transfers?account_number=${A.account_number}`)).body.data.find((t) => t.amount_cents === 1313);
ok(failed?.status === "FAILED", "refused transfer recorded as FAILED", failed);

// Unknown outcome (HTTP 503) → held, not reversed
const k = idem("u1");
r = await call("POST", "/v1/transfers", { idempotency_key: k, from_account_number: A.account_number, rail: "INTERAC_ETRANSFER", recipient: "pat@example.com", recipient_name: "Pat Payee", amount_cents: 1414 });
ok(r.status === 202 && r.body.status === "PENDING" && r.body.funds_held === true, "VoPay 503 → 202 PENDING, funds held", r.body);
ok((await bal()) === before - 1414, "unknown outcome: balance stays debited (not reversed)");
r = await call("POST", "/v1/transfers", { idempotency_key: k, from_account_number: A.account_number, rail: "INTERAC_ETRANSFER", recipient: "pat@example.com", recipient_name: "Pat Payee", amount_cents: 1414 });
ok(r.body.deduplicated === true && r.body.transfer.status === "PENDING", "retry with same idempotency key does not resend");
ok(calls.filter((c) => c.f.Amount === "14.14").length === 1, "VoPay was called exactly once for the uncertain transfer");

// connection test (read-only balance call)
console.log("— Connection test —");
{
  const test = async () => { const tr = await fetch(BASE + "/v1/admin/providers/test", { method: "POST", headers: { "Content-Type": "application/json", Authorization: "Bearer " + unlocked.token }, body: JSON.stringify({ provider: "vopay" }) }); return { status: tr.status, text: await tr.text() }; };
  const before = calls.length;
  let tr = await test();
  let res = JSON.parse(tr.text).results[0];
  ok(tr.status === 200 && res.state === "connected" && res.live_rail === true, "VoPay test: credentials accepted via the documented GET", res);
  ok(calls.slice(before).every((c) => c.path.startsWith("account/balance")) && calls[before].method === "GET", "test only reads the balance (GET, no payout endpoints)", calls.slice(before).map((c) => c.method + " " + c.path));
  ok(!tr.text.includes("424242") && !tr.text.includes("secret_test") && !tr.text.includes("key_test"), "result carries neither balance nor credentials");
  balanceGetAllowed = false;
  tr = await test();
  res = JSON.parse(tr.text).results[0];
  ok(res.state === "connected" && calls.at(-1).method === "POST", "falls back to POST when the server refuses GET", { res, last: calls.at(-1)?.method });
}

console.log(`\n${pass} passed, ${fail} failed`);
server.close();
process.exit(fail ? 1 : 0);
