# deadbolt_wasm device API

`deadbolt_wasm` runs the same `deadbolt` vault library as the CLI (see `docs/WASM_DEVICE.md`) as
a stateful *device*: it has its own device key, its own sealed vault files, and syncs and pairs
over blood-p2p. Built for `wasm32-unknown-unknown` it is a zero-import cdylib; natively it is
linked through `pkg/db_ffi`.

## From Blood

A Blood app that compiles `deadbolt_wasm` in (the blood-web extension in `extension/`) calls the
device functions directly, with no C ABI in between:

```blood
let h: u64 = deadbolt_wasm.dbw_device_new_impl(0u32) // 0: in-memory volume, saved with `save`
let rc: i32 = provide { crypto.Unaudited } {
    deadbolt_wasm.dbw_device_call_impl(h, req_bytes, mut out, mut written)
}
// rc 2: `out` was too small; `written` is the size needed. The response is kept: call again
// with an empty request and a buffer of that size.
deadbolt_wasm.dbw_device_free_impl(h)
```

Every request is a JSON object `{"op": ..., ...}`; every response is `{"ok": true, ...}` or
`{"ok": false, "error": "..."}`. The host adds two fields to each request:

- `entropy`: at least 32 random bytes, hex (`crypto.getRandomValues` in a browser), mixed into
  the device DRBG.
- `now_ms`: the wall clock.

A browser host persists the vault itself: `load` the archive at start, and `save` after every
write and every sync. It also runs the network loop: after every call, `net_poll`, perform its
`actions` (`ws_open {url}`, `ws_text {text}`, `ws_bin {b64}`, `ws_close`), feed WebSocket
events back as `net_event {kind: ws_open | ws_text | ws_bin | ws_close | tick}`, and send `tick`
after `next_ms` (`-1`: idle). A host that can run WebRTC passes `rtc: true` to `sync_now`, performs
`rtc {cmd}` actions on its `RTCPeerConnection` and feeds `net_event {kind: rtc, ev: {...}}` back
(see `docs/WASM_DEVICE.md`, "Direct connections"). Sync and pairing need a context that outlives the popup (the MV3
service worker).

The stateless ops (`selftest`, `version`, `templates_list`, `blake3`, `totp_*`, `gen_*`,
`import_parse`, `send_*`, `passkey_*`, `rbsr_*`, `ask_*`, ...) take no device:
`deadbolt_wasm.dbw_handle_bytes(req)` answers them in the same JSON shape.

## C ABI exports

Native hosts and plain wasm hosts use the exported functions:

| export | |
| --- | --- |
| `dbw_device_new(native: u32) -> u64` | new device handle (`0` = in-memory volume; non-zero = system Fs/Random/Clock), `0` on failure |
| `dbw_device_call(h, req_ptr, req_len, out_ptr, out_len, written_ptr) -> i32` | `0` ok, `2` buffer too small (response kept: call again with an empty request), `3` bad handle |
| `dbw_device_free(h) -> i32` | wipe and free |
| `dbw_call(req_ptr, req_len, out_ptr, out_len, written_ptr) -> i32` | stateless ops; `0` ok, `2` buffer too small (retry-safe) |
| `dbw_selftest() -> i32` | `0` if the crypto self-test passes |

Mobile links the same ops natively through `pkg/db_ffi` (`dbf_device_new/call/free`, `dbf_call`),
where the system filesystem, randomness and clock answer and `load` takes
`{"vault_dir": "/path"}`.

## Ops

| op | request | response |
| --- | --- | --- |
| `status` | | `vault`, `unlocked`, `vault_id`?, `device_id`? |
| `load` | `archive` (base64 from `save`) | `vault` |
| `save` | | `archive`: every vault file, already sealed at rest |
| `create` | `password` | `vault_id`, `device_id`, `unlock_key`, `recovery_key_id`, `secret_key`, `recovery_words` |
| `unlock` | `password`, `secret_key` (runs the KDF), or `unlock_key` (hex, from an earlier `create` or `unlock`; no KDF) | as `status`, plus `unlock_key` |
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
| `health` | | `score`, `total_items`, `weak_count`, `reused_count`, `common_count`, `old_count`, `missing_2fa_count`, `expiring_count`, `findings`: `[{id_hex, title, kind, severity, detail, entropy_bits}]` (no passwords) |
| `passkey_list` | `origin`, `rp_id`? | `rp_id`, `passkeys`: `[{id, title, username, credential_id}]` |
| `passkey_register` | `origin`, `rp_id`?, `rp_name`?, `user_id` (b64url), `user_name`, `user_display`?, `challenge` (b64url), `exclude`?: `[credential_id]` | `id`, `credential_id`, `client_data_json`, `attestation_object`, `authenticator_data`, `public_key`, `public_key_algorithm` (-7) |
| `passkey_assert` | `origin`, `rp_id`?, `challenge` (b64url), `allow`?: `[credential_id]`, `id`? (item to use) | `id`, `credential_id`, `client_data_json`, `authenticator_data`, `signature`, `user_handle` |
| `devices` | | `devices`: `[{id, name, role, active, current}]` |
| `pair` | `code` (the 22-character pairing code, or a URL ending in it), `password`, `name`? (this device's name, default `Browser`) | starts joining; progress in `sync_status` |
| `sync_now` | `rtc`? (the host runs WebRTC) | starts a sync with every peer device |
| `sync_status` | | `phase`, `error`, `last_sync_ms`, `peers`, `path`, `direct` |
| `net_poll` / `net_event` | the network loop above | |

The item ops (`items` through `item_delete`), `totp`, `autofill`, `health`, the `passkey_*` ops,
`devices` and `sync_now` need an unlocked vault (error `locked` otherwise). Overviews are `{id, title, username, url, template, favorite,
conflict, tags}`; they never carry passwords or other secret fields.

Passkeys are vault items with template `passkey`. The host passes the origin it trusts (never
one the page wrote); `rp_id` defaults to the origin's host and must match it. Binary values are
base64url. `passkey_assert` stores the new sign count.
