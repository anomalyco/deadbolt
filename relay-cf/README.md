# Deadbolt Cloudflare relay + blind node (optional)

Standalone, opt-in Cloudflare Worker implementation of Deadbolt's stateless
WebSocket relay and ciphertext-only blind storage node. It stores zero vault
secrets and zero plaintext. Pure TypeScript; no dependencies.

## Layout

- `src/index.ts` — Worker router: `GET /health` → `200 ok`,
  `GET /relay/:routeId` → `RELAY_DO`, `GET /blind/:routeId` → `BLIND_DO`.
  `routeId` must be 64 lowercase hex characters (32 bytes).
- `src/relay_do.ts` — `RelayRoomDO`, stateless-at-rest WebSocket relay with
  WebSocket Hibernation (no SQLite/R2 writes). Up to 8 peers per route; extra
  peers and rate-limited peers get a binary `THROTTLE` frame (prefix `0x54`)
  followed by WebSocket Close code `4029`. Supports `PING`/`PONG`, `PEERS`
  join/leave notifications, and strictly unicast `FWD` (`[dst_peer_id, payload]`
  JSON frame or object form; never broadcast).
- `src/blind_do.ts` — `BlindRouteDO`, opt-in blind node with WebSocket
  Hibernation and SQLite tables `blobs`, `pins`, `meta`. Stores public
  `write_pk` / `admin_pin_pk` only. Inline blobs ≤ 64 KiB live in SQLite;
  larger blobs (up to 18 MiB) are offloaded to the optional `BLIND_R2` bucket.
  Per-route default quota is 32 MiB with 64-byte per-blob accounting; overflow
  evicts oldest unpinned blobs FIFO, deleting R2 objects and advancing
  `eviction_gen`. `PUSH` and `PIN_SET` verify Ed25519 signatures via
  WebCrypto `crypto.subtle` over the Blood sync-write domain, enforce strict
  monotonic `msg_seq` and pin `seq`, and verify object digests (BLAKE3 pure-TS
  matching Blood, or SHA-256 via `crypto.subtle` when `hash_algo: "sha256"`).
  Rate limits also send `THROTTLE` + Close `4029`.

## Local development

```sh
bun run typecheck   # tsc --noEmit (requires a local TypeScript compiler)
bun run build       # bundles to dist/ with Bun, no npm install required
npx wrangler dev    # local Workers runtime
```

Deploy with `npx wrangler deploy` after setting your own Worker name/route and
creating the optional `deadbolt-blind-objects` R2 bucket (remove the
`[[r2_buckets]]` block if you do not want >64 KiB objects). The checked-in
`wrangler.toml` has no account IDs, routes, or secrets; supply them per
deployment. `RELAY_DO` and `BLIND_DO` are SQLite-backed Durable Objects.

## Notes

- RelayDO is deliberately stateless at rest and never touches SQLite or R2.
- BlindDO speaks JSON text frames: `HELLO`, `REGISTER` (public keys),
  `PUSH` (whole object or chunked), `PIN_SET`, `PIN_LIST`, `HAVE`, `FETCH`,
  `PING`/`PONG`.
- Cloudflare Workers cannot bind raw UDP sockets. The UDP STUN echo / rendezvous
  service (`deadbolt relay`) runs on a separate tiny VM, not in this Worker.
