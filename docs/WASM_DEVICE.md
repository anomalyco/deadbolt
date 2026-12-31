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

### Direct connections (WebRTC)

The browser's `p2p_conn` link always runs on the relay (no UDP in a browser), so a sync link also
asks for a WebRTC DataChannel the browser hosts (`pkg/db_p2p/link_rtc.blood`):

1. A host that can run WebRTC passes `rtc: true` to `sync_now`, performs `rtc {cmd}` actions on its
   `RTCPeerConnection` (`open` with ICE servers, `answer`, `cand`, `send`, `close`) and feeds back
   `net_event {kind: rtc, ev}` (`offer`, `cand`, `open` with the selected candidate pair, `msg`,
   `close`). In the extension an offscreen document (`chrome.offscreen`, reason `WEB_RTC`) holds it.
2. The offer, the answer and trickled candidates travel on a second stream of the authenticated,
   encrypted carrier, never as relay signaling, so the relay cannot swap the DTLS fingerprints. The
   native end answers with a `raw_datachannel_mode` `p2p_conn` on the link's UDP socket.
3. The browser holds its messages until the DataChannel opens or fails (at most 5 s); each end then
   switches and sends `SWITCH n` (messages it sent on the carrier first), so the switch never
   reorders the stream. A native end without UDP (`--relay-only`) declines at once; a browser
   without UDP, or a network that drops it, stays on the relay. `sync_status` reports `path` and
   `direct` (messages the last sync moved over the DataChannel).

## The extension as host

The extension's popup (`extension/`) is a blood-web app that compiles `deadbolt_wasm` in and calls
`dbw_device_call_impl` directly (no C ABI, no JS shim). It keeps the archive in
`chrome.storage.local`, the unlock key for the session in `chrome.storage.session` (wiped by the
service worker at the 15-minute timeout or OS lock), and runs the relay socket with blood-web's
`Subs.socket` (`extension/net.blood`) and WebRTC through the offscreen document. Pairing and sync run while the popup is open: it syncs on
unlock and after every write. Passkeys are vault items (template `passkey`) the device creates and
signs with (`passkey_register` / `passkey_assert`); the browser-reported origin is checked against
the RP ID in the wasm.
