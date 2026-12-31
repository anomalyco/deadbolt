# blood-web MV3 adapter (proposed upstream)

App-agnostic glue that lets a zero-import blood-web wasm app run as a Chrome MV3 extension.
It holds no Deadbolt logic: every decision (what to store, which field is a password, origin
matching, when to fill) is made in Blood. These files are meant to move into
`anomalyco/blood-web` `js/`; they live here until blood-web grows an extension target.

- `blood-mv3-popup.js`: registers a capability on `window.__bw_caps` so an extension page's
  island can call `chrome.*` with JSON requests (`Cmds.audio(bytes)` out, `Subs.audio_msg` in;
  see "Upstream gap" below). Ops: `tab`, `local.get|set|remove`, `session.get|set|remove`,
  `tab.send` (message the top-frame content runtime, injecting it on demand), `badge`, `close`.
  Every reply carries 32 bytes of `crypto.getRandomValues` entropy (`rand`) and `now` (ms).
- `blood-mv3-content.js`: top-frame content runtime. `scan` lists the page's inputs, `fill`
  sets values by index after re-checking the expected origin, and submits of forms holding a
  filled password field are forwarded to the service worker as a capture.
- `blood-mv3-sw.js`: service worker. Keeps the latest capture per tab in
  `chrome.storage.session` (origin taken from the sender, never from the page) and badges the tab.
  Auto-lock: session keys named in `bw.lock_keys` are removed at `bw.lock_at` (epoch ms, via
  `chrome.alarms`) or when the OS screen locks (`chrome.idle`).

Upstream gap: blood-web has no named generic capability, so the popup bridge rides the audio
capability slot (`Cmds.audio` / `Subs.audio_msg`, `window.__bw_caps.audio`). The fix upstream is a
`Cmds.cap(name, bytes)` + `Subs.cap_msg(name)` pair dispatching to `window.__bw_caps[name]`.
