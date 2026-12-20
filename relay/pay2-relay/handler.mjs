// Pay2.House relay: a small, locked-down forwarder for hosts that are NOT Cloudflare Workers.
//
// Why it exists: Pay2.House's own Cloudflare protection answers requests that come from Cloudflare Workers with an
// HTTP 403 block page, before the API sees them. Tidal then sends the same already-signed request through this
// relay, which runs elsewhere (Supabase Edge Functions, AWS Lambda, Deno Deploy, Cloud Run…).
//
// What it is NOT: an open proxy. It needs the shared relay token, accepts exactly one call shape
// ({path, form}: path one of four Pay2.House API paths, form exactly sign_token + api_key), and only ever talks
// to the one upstream host. It holds no Pay2.House credentials: Tidal signs the request, the relay forwards it.
// It never logs bodies, never follows redirects and never retries (Pay2.House has no idempotency field).
//
// Answer shape: HTTP 200 {relay:"tidal-pay2/1", upstream_status, content_type, text, ray, mitigated} whenever Pay2.House
// answered at all (whatever its status). Anything else (401/400/405/413/502/503) is the relay's own answer.

export const RELAY_VERSION = "tidal-pay2/1";
const PATHS = new Set(["/api/wallets/details", "/api/transfers/create", "/api/transfers/details", "/api/transfers"]);
const MAX_REQUEST = 8192;
const MAX_REPLY = 64 * 1024;

const enc = new TextEncoder();
async function sha256(s) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(s)));
}
async function safeEqual(a, b) {
  const [x, y] = await Promise.all([sha256(a), sha256(b)]);
  let d = 0;
  for (let i = 0; i < x.length; i++) d |= x[i] ^ y[i];
  return d === 0;
}

/** cfg: { secret, upstream = "https://pay2.house", timeoutMs = 15000 } */
export async function handle(req, cfg) {
  const out = (status, obj) =>
    new Response(JSON.stringify(obj), { status, headers: { "Content-Type": "application/json", "Cache-Control": "no-store" } });
  const secret = (cfg.secret ?? "").trim();
  if (secret.length < 24) return out(503, { error: "relay_not_configured" });
  if (req.method !== "POST") return out(405, { error: "post_only" });
  if (!(await safeEqual(req.headers.get("x-relay-token") ?? "", secret))) return out(401, { error: "bad_relay_token" });

  const declared = Number(req.headers.get("content-length") ?? "0");
  if (declared > MAX_REQUEST) return out(413, { error: "too_large" });
  const raw = await req.text();
  if (raw.length > MAX_REQUEST) return out(413, { error: "too_large" });

  let body;
  try {
    body = JSON.parse(raw);
  } catch {
    return out(400, { error: "bad_json" });
  }
  if (!body || typeof body !== "object" || typeof body.path !== "string" || typeof body.form !== "string") return out(400, { error: "bad_shape" });
  if (!PATHS.has(body.path)) return out(400, { error: "path_not_allowed" });
  const keys = [...new URLSearchParams(body.form).keys()].sort().join(",");
  if (keys !== "api_key,sign_token") return out(400, { error: "form_not_allowed" });

  const upstream = (cfg.upstream || "https://pay2.house").replace(/\/+$/, "");
  let r;
  try {
    r = await fetch(upstream + body.path, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json", "User-Agent": "Tidal-Pay2-Relay/1.0" },
      body: body.form,
      redirect: "manual",
      signal: AbortSignal.timeout(cfg.timeoutMs ?? 15000),
    });
  } catch (e) {
    // We cannot tell whether the request reached Pay2.House, so the caller must treat this as "unknown".
    return out(502, { error: "upstream_unreachable", detail: e && e.name ? String(e.name) : "network" });
  }
  const text = (await r.text()).slice(0, MAX_REPLY);
  console.log(`pay2-relay ${body.path} -> ${r.status}`);
  return out(200, {
    relay: RELAY_VERSION,
    upstream_status: r.status,
    content_type: r.headers.get("content-type"),
    text,
    ray: r.headers.get("cf-ray"),
    mitigated: r.headers.get("cf-mitigated"),
  });
}
