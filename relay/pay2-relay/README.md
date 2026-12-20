# Pay2.House relay

A locked-down forwarder for when Pay2.House's firewall blocks Cloudflare Workers. See the "Relay" part of the
Pay2.House section in the main README for when you need it and how Tidal uses it.

- `handler.mjs`: the relay (plain Web-standard JavaScript, runs on Deno, Node 18+, Workers-compatible runtimes).
- `index.ts`: Supabase Edge Function entrypoint (deploy with `verify_jwt` **off**; the relay authenticates itself).

Settings: `RELAY_SECRET` (required, at least 24 characters; the same value goes into Tidal's *Relay secret*) and
optionally `UPSTREAM_BASE` (default `https://pay2.house`).

Contract: `POST` JSON `{"path": "/api/wallets/details", "form": "sign_token=…&api_key=…"}` with header
`x-relay-token`. Answers HTTP 200 `{relay:"tidal-pay2/1", upstream_status, content_type, text, ray, mitigated}` whenever
Pay2.House answered; otherwise its own 400/401/405/413/502/503.
