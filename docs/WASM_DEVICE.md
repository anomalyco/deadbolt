# Browser device (`apps/deadbolt-wasm`)

The Chrome extension is a full Deadbolt device. `apps/deadbolt-wasm` links the same
`deadbolt` library the CLI uses and runs it inside a zero-import `wasm32-unknown-unknown`
cdylib with these layers provided in place of the host:

- `std.sys.Fs`: `std.sys.MemFs()` over a `std.sys.MemoryVolume` kept in a `std.hot` box
  between calls. The host persists the volume as an opaque archive (every file in it is
  already sealed at rest exactly as on disk) and hands it back on load.
- `std.sys.Random`: a BLAKE3 DRBG seeded and reseeded from host entropy
  (`crypto.getRandomValues`) passed with each call.
- `std.sys.Clock`: the host's `Date.now()` passed with each call.
- `std.sys.Env` / `std.sys.Stdio`: empty / null.

So vault create, unlock, item writes, replay and merge are the CLI's code, byte for byte.

## Sync and pairing over blood-p2p

Browsers cannot open sockets to peers, so the wasm never does I/O. The host owns one WebSocket to
the relay (`wss://p2p.anoma.ly/ws`) and pumps bytes; peer links run over relay data frames:

- host -> wasm: `net_event` (`ws_open`, `ws_text`, `ws_bin`, `ws_close`, `tick`)
- wasm -> host: `net_poll` actions (`ws_open {url}`, `ws_text`, `ws_bin`, `ws_close`) and `next_ms`

The sync and pairing engines in `pkg/db_p2p` are sans-IO state machines (feed bytes, get outgoing
frames, tick, done), so the wasm runs the same code as the CLI.

## The extension as host

The extension's popup (`extension/`) is a blood-web app that compiles `deadbolt_wasm` in and calls
`dbw_device_call_impl` directly (no C ABI, no JS shim). It keeps the archive in
`chrome.storage.local`, the unlock key for the session in `chrome.storage.session` (wiped by the
service worker at the 15-minute timeout or OS lock), and runs the relay socket with blood-web's
`Subs.socket` (`extension/net.blood`). Pairing and sync run while the popup is open: it syncs on
unlock and after every write. Passkeys are vault items (template `passkey`) the device creates and
signs with (`passkey_register` / `passkey_assert`); the browser-reported origin is checked against
the RP ID in the wasm.
