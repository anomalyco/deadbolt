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

Browsers cannot open sockets, so the wasm never does I/O. The host owns one signaling
WebSocket to the relay (`wss://p2p.anoma.ly/ws`) and one `RTCPeerConnection` + DataChannel
per peer, and pumps bytes:

- host -> wasm: `net_event` (relay frame, DataChannel open/message/close, timer)
- wasm -> host: `net_poll` actions (send relay frame, send on DataChannel, open/close a peer)

For this to work, the sync session and the pairing flow in the shared sync/pair code must be
sans-IO state machines (`feed(bytes) -> outgoing frames`, `tick(now)`, `is_done`), with the
socket loop kept in the CLI adapter. Native peers talk to a browser peer in blood-p2p's
`raw_datachannel_mode` (plain DataChannel messages, raw `relay_data` fallback), so app-level
encryption (Noise) stays inside the deadbolt session.
