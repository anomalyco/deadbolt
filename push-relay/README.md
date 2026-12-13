# Deadbolt push relay

A prototype, accountless Cloudflare Worker that wakes an iPhone or iPad when another device asks it for a secret. The app registers a random 64-hex routing ID with its APNs token (`POST /v1/register`, authorized by a random registration secret of which the relay keeps only a SHA-256 hash) and publishes the routing ID and relay origin in each vault. A desktop whose `config.toml` sets the same `push_relay_url` posts `{"routing_id", "expires_unix"}` to `/v1/wake` beside each signed request. The push always reads "A device is asking for a secret" and carries nothing from the request. The app side is in docs/ios.md, "Approval notifications".

`bun test` runs the tests; `bun run dev` runs a local relay that logs instead of calling Apple (`APNS_MODE=log`). Live mode (`APNS_MODE=send`) needs `APNS_TOPIC` set to the app's bundle ID and `APNS_TEAM_ID`, `APNS_KEY_ID` and `APNS_PRIVATE_KEY` supplied as secrets.

Before production, configure per-IP rate limiting for `POST /v1/register` at the Cloudflare edge. Set a WAF rate-limiting rule, or enable the `REGISTER_LIMIT` example in `wrangler.jsonc` with a unique numeric namespace ID and the desired threshold. The Worker uses Cloudflare’s connecting IP for this binding, before allocating a route.

Registering or refreshing a route gives it a 90-day lifetime. Unregistering removes the target immediately and retains ownership for 30 days. The route’s alarm then erases its storage. Each route allows one wake every 10 seconds and at most 200 per UTC day, including failed delivery attempts.