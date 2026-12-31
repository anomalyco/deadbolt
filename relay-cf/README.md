# Deadbolt Cloudflare relay + Send (optional)

Standalone, opt-in Cloudflare Worker implementation of Deadbolt's stateless
WebSocket relay and burn-after-read `/send`. It stores zero vault secrets and
zero plaintext. The blind storage node is `deadbolt node` over blood-p2p (see the
top-level README), not a Worker. Pure TypeScript; no runtime dependencies.

## Layout

- `src/index.ts` — Worker router and Durable Object exports (`RelayRoomDO`,
  `SendDO`): `GET /health` -> `200 ok`, `GET /ws` -> shared `RELAY_DO`,
  `GET /relay/:routeId` -> per-route `RELAY_DO`, `/send` and `/s/:id` ->
  `SEND_DO`. `routeId` must be 64 lowercase hex characters (32 bytes).
- `src/shared.ts` — Shared constants, ambient Cloudflare types, hex/base64,
  `BigInt` `u64` parsing/LE codecs, binary `THROTTLE` frame encoding
  (`0x54 || u64_le(retry_after_ms) || utf8(reason)`, `<= 125 B`), UTF-8 size
  guard (`65536 B`), Ed25519 verification, and token-bucket rate limiting.
- `src/relay_do.ts` — `RelayRoomDO`, stateless-at-rest WebSocket relay with
  WebSocket Hibernation (no SQLite/R2 writes). Speaks Blood's binary framing
  with no unsolicited JSON text `HELLO`:
  - `0x31` `RelayReg` (`34..41 B`, canonical `41 B`: `0x31 || route_id[32] ||
    peer_id_u32_le[4] || 0[4]`; `peer_id == 0` assigns a random non-zero 4-byte
    ID; duplicates close with `1008`).
  - `0x30` `RelayFwd` (`0x30 || route_id[32] || dst_id_u32_le[4] ||
    src_id_u32_le[4] || inner`; strictly unicast, server stamps `src_id`).
  - `0x32` `RelayPeers` (`0x32 || self_id_u32_le[4] || count[1] ||
    peer_id_u32_le[4]*`).
  Up to 8 peers per route; rejected full-route sockets receive binary `THROTTLE`
  + Close `4029` without attaching state. Frames `> 65536 B` close with `1009`.
- `src/send_do.ts` & `src/send_viewer.ts` — `SendDO`, burn-after-read sealed
  blobs (> 64 KiB offloaded to the optional `SEND_R2` bucket) and the `/s/:id`
  viewer.

## Local development

```sh
bun test            # unit tests
bun run typecheck   # tsc --noEmit (requires a local TypeScript compiler)
bun run build       # bundles to dist/ with Bun, no npm install required
npx wrangler dev    # local Workers runtime
```

Deploy with `npx wrangler deploy` after setting your own Worker name/route and
creating the optional `deadbolt-blind-objects` R2 bucket (bound as `SEND_R2`).
The `v3` migration deletes the old `BlindRouteDO` class and its storage.
