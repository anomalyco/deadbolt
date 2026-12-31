# deadbolt.wasm device API

`deadbolt.wasm` is a zero-import `wasm32-unknown-unknown` cdylib that runs the same
`deadbolt` vault library as the CLI (see `docs/WASM_DEVICE.md`). The browser extension is a
full device: it has its own device key, its own sealed vault files, and syncs and pairs over
blood-p2p. `host.js` (next to this file) is the whole host side: load it, create a device, call
ops, persist the archive, and run `Net` for sync.

```js
import { loadDeadbolt, Net } from "./host.js"
const db = await loadDeadbolt(await (await fetch("deadbolt.wasm")).arrayBuffer())
const d = db.device()
d.call("load", { archive })            // from IndexedDB, if any
d.call("unlock", { password, secret_key })
const { items } = d.call("search", { query: "git" })
const { archive: next } = d.call("save") // persist after every write and every sync
const net = new Net(d, { onChange: (s) => render(s) })
net.start()
d.call("pair", { code: "word word word word", password })
```

## From Blood (blood-web extension)

A Blood app that compiles `deadbolt_wasm` in (the blood-web popup / service worker) skips the
C ABI and calls the same functions directly; the JSON in and out is identical:

```blood
let h: u64 = deadbolt_wasm.dbw_device_new_impl(0u32)
let rc: i32 = deadbolt_wasm.dbw_device_call_impl(h, req_bytes, mut out, mut written)
```

The host still has to add `entropy` (32 bytes from `crypto.getRandomValues`) and `now_ms` to
every request, and run the network loop that `Net` in `host.js` implements: after every call,
`net_poll`, perform its `actions` (`ws_open {url}`, `ws_text {text}`, `ws_bin {b64}`,
`ws_close`), feed WebSocket events back as `net_event {kind: ws_open | ws_text | ws_bin |
ws_close | tick}`, and send `tick` after `next_ms` (`-1`: idle). Sync and pairing need a
context that outlives the popup (the MV3 service worker).

The old stateless snapshot ops (`vault_init`, `vault_unlock_list`, `vault_add`, ... with a
`state_blob`) are a different, non-syncing vault format. They stay only until their callers move
to the device ops, then they are deleted.

## Exports

| export | |
| --- | --- |
| `dbw_device_new(native: u32) -> u64` | new device handle (`0` = browser memory volume) |
| `dbw_device_call(h, req_ptr, req_len, out_ptr, out_len, written_ptr) -> i32` | `0` ok, `2` buffer too small (response kept: call again with an empty request), `3` bad handle |
| `dbw_device_free(h) -> i32` | wipe and free |

Every request is a JSON object `{"op": ..., ...}`; `host.js` adds `entropy` (32 random bytes,
hex, mixed into the device DRBG) and `now_ms` (wall clock) to each one. Every response is
`{"ok": true, ...}` or `{"ok": false, "error": "..."}`.

Mobile links the same ops natively through `pkg/db_ffi` (`dbf_device_new/call/free`), where the
system filesystem, randomness and clock answer and `load` takes `{"vault_dir": "/path"}`.

## Ops

| op | request | response |
| --- | --- | --- |
| `status` | | `vault`, `unlocked`, `vault_id`?, `device_id`? |
| `load` | `archive` (base64 from `save`) | `vault` |
| `save` | | `archive`: every vault file, already sealed at rest |
| `create` | `password` | `vault_id`, `device_id`, `secret_key`, `recovery_words` |
| `unlock` | `password`, `secret_key` | as `status` |
| `lock` | | |
| `items` / `search` | `query`? (all terms must match title, username, url, template or tags) | `items`: overviews |
| `item_get` | `id` | `id`, `title`, `template`, `notes`, `conflict`, `fields`: `[{name, value, secret}]`, `conflicts`: `[{field, notes, secret, values}]` (every concurrent value of a field edited on two devices at once; `item_edit` with a new value resolves it) |
| `item_add` | `title`, `template`?, `username`?, `password`?, `url`?, `notes`?, `tags`?, `favorite`?, `fields`? | `id` |
| `item_edit` | `id` plus any `item_add` field (missing ones keep their value) | `id` |
| `item_delete` | `id` | |
| `totp` | `id` | `code`, `remaining`, `period`, `issuer`, `label` |
| `totp_uri` | `uri` (`otpauth://totp/...`) | as `totp` |
| `generate` | `kind`: `password` (`len`, `lower`, `upper`, `digits`, `symbols`, `avoid_ambiguous`) or `passphrase` (`words`, `sep`) | `value` |
| `autofill` | `url` of the tab | `items` with `score` (100 same host, 80 same site; https items never fill http) |
| `devices` | | `devices`: `[{id, name, role, active, current}]` |
| `pair` | `code` (four words), `password` | starts joining; progress in `sync_status` |
| `sync_now` | | starts a sync with every peer device |
| `sync_status` | | `phase`, `error`, `last_sync_ms`, `peers` |
| `net_poll` / `net_event` | used by `Net` | |

Overviews are `{id, title, username, url, template, favorite, conflict, tags}`; they never carry
passwords or other secret fields.
