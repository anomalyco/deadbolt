# blood-web MV3 adapter (proposed upstream)

App-agnostic glue that lets a zero-import blood-web wasm app run as a Chrome MV3 extension.
It holds no Deadbolt logic: every decision (what to store, which field is a password, origin
matching, when to fill) is made in Blood. These files are meant to move into
`anomalyco/blood-web` `js/`; they live here until blood-web grows an extension target.

- `blood-mv3-popup.js`: registers a capability on `window.__bw_caps` so an extension page's
  island can call `chrome.*` with JSON requests (`Cmds.audio(bytes)` out, `Subs.audio_msg` in;
  see "Upstream gap" below). Ops: `tab`, `local.get|set|remove`, `session.get|set|remove`,
  `tab.send` (message the top-frame content runtime, injecting it on demand), `badge`, `close`,
  `rtc` (forward a command to the offscreen WebRTC host, creating it on first use; its events come
  back as unsolicited replies tagged `rtc.ev`).
  Every reply carries 32 bytes of `crypto.getRandomValues` entropy (`rand`) and `now` (ms).
- `blood-mv3-content.js`: top-frame content runtime. `scan` lists the page's inputs, `fill`
  sets values by index after re-checking the expected origin, and submits of forms holding a
  filled password field are forwarded to the service worker as a capture. It also relays WebAuthn
  calls from `blood-mv3-page.js` over a private `MessagePort` to the service worker and hands the
  popup's `webauthn.reply` back after re-checking the origin.
- `blood-mv3-page.js`: page-world (`world: MAIN`, `document_start`, top frame) stand-in for
  `navigator.credentials.create/get`. It serializes `publicKey` options and rebuilds the answer as a
  `PublicKeyCredential`; conditional calls, non-ES256 creates and `fallback` answers go to the
  browser's own WebAuthn.
- `blood-mv3-offscreen.html` / `blood-mv3-offscreen.js`: WebRTC host. MV3 service workers have no
  `RTCPeerConnection` and the popup is short-lived, so an offscreen document (reason `WEB_RTC`)
  holds the peer connections. A page connects a `bw.rtc` port and drives them by id (`open` with
  ICE servers -> `offer` and `cand` events; `answer`, `cand`, `send`, `close`; events `open` with
  the selected candidate pair's types and RTT, `msg`, `close`). Connections die with their port,
  and the document closes itself when no page is connected.
- `blood-mv3-sw.js`: service worker. Keeps the latest capture per tab in
  `chrome.storage.session` (origin taken from the sender, never from the page) and badges the tab.
  Keeps the pending WebAuthn call per tab (`bw.webauthn.<tab>`, same origin rule) and opens the
  popup for it.

## Why these stay JavaScript

Everything Deadbolt decides runs in Blood (the popup wasm). What is left is what MV3 only lets JS
do: a service worker script (MV3 cannot start a wasm worker as the background), content scripts
that read the DOM and register listeners in the page (blood-web islands mount into extension pages,
not into other sites' documents), a page-world script that replaces `navigator.credentials` before
the page runs, and the popup's `chrome.*` calls (blood-web has no extension API). The relay socket
needs no JS of ours: the popup uses blood-web's `Subs.socket`. WebRTC does: blood-web has no
`RTCPeerConnection` binding, and only a document can hold one (the offscreen host).
  Auto-lock: session keys named in `bw.lock_keys` are removed at `bw.lock_at` (epoch ms, via
  `chrome.alarms`) or when the OS screen locks (`chrome.idle`).

Upstream gap: blood-web has no named generic capability, so the popup bridge rides the audio
capability slot (`Cmds.audio` / `Subs.audio_msg`, `window.__bw_caps.audio`). The fix upstream is a
`Cmds.cap(name, bytes)` + `Subs.cap_msg(name)` pair dispatching to `window.__bw_caps[name]`.
