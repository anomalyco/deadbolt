# Deadbolt push relay

Before production, configure per-IP rate limiting for `POST /v1/register` at the Cloudflare edge. Set a WAF rate-limiting rule, or enable the `REGISTER_LIMIT` example in `wrangler.jsonc` with a unique numeric namespace ID and the desired threshold. The Worker uses Cloudflare’s connecting IP for this binding, before allocating a route.

Registering or refreshing a route gives it a 90-day lifetime. Unregistering removes the target immediately and retains ownership for 30 days. The route’s alarm then erases its storage. Each route allows one wake every 10 seconds and at most 200 per UTC day, including failed delivery attempts.
