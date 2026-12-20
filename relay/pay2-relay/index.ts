// Supabase Edge Function entrypoint for the Pay2.House relay. Deploy with verify_jwt OFF: the relay does its own
// authentication (the x-relay-token header, compared in constant time).
// Secrets: RELAY_SECRET (required, ≥ 24 characters). Optional: UPSTREAM_BASE (default https://pay2.house).
import { handle } from "./handler.mjs";

Deno.serve((req: Request) =>
  handle(req, {
    secret: Deno.env.get("RELAY_SECRET") ?? "",
    upstream: Deno.env.get("UPSTREAM_BASE") ?? "https://pay2.house",
  }),
);
