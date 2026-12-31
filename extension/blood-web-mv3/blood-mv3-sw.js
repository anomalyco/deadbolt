// blood-mv3-sw.js: service worker for blood-web MV3 extensions. App-agnostic.
// Keeps the latest top-frame capture per tab in chrome.storage.session, keyed "bw.capture.<tabId>",
// and the pending WebAuthn call per tab under "bw.webauthn.<tabId>", each with the origin taken
// from the sender, never from the page. Badges the tab and opens the popup for WebAuthn calls.
const KEY = (tabId) => "bw.capture." + tabId;
const WEBAUTHN = (tabId) => "bw.webauthn." + tabId;

// Content scripts never read storage: keep chrome.storage.local (sealed vault, device secret
// key) out of reach of web renderer processes (Chrome 139+; older Chrome keeps the default).
const trustedOnly = () => chrome.storage.local.setAccessLevel?.({ accessLevel: "TRUSTED_CONTEXTS" }).catch(() => {});
trustedOnly();
chrome.runtime.onInstalled.addListener(trustedOnly);
chrome.runtime.onStartup.addListener(trustedOnly);

// The document's real origin is sender.origin; a sandboxed page (CSP sandbox) on victim.com has
// URL https://victim.com/... but origin "null", and must not be credited with victim.com.
function topFrame(sender) {
  const tab = sender.tab;
  if (sender.id !== chrome.runtime.id || !tab || typeof tab.id !== "number" || sender.frameId !== 0 || !sender.url) return null;
  let origin;
  try { origin = new URL(sender.url).origin; } catch { return null; }
  if (typeof sender.origin !== "string" || sender.origin !== origin) return null;
  return /^https?:/.test(origin) ? { tab: tab.id, origin } : null;
}

chrome.runtime.onMessage.addListener((msg, sender, send) => {
  const at = msg && topFrame(sender);
  if (!at) return false;
  if (msg.bw === "capture" && Array.isArray(msg.fields)) {
    const fields = msg.fields.slice(0, 64);
    chrome.storage.session.set({ [KEY(at.tab)]: { origin: at.origin, ts: Date.now(), fields } })
      .then(() => chrome.action.setBadgeText({ tabId: at.tab, text: "1" }))
      .catch(() => {});
  } else if (msg.bw === "webauthn" && typeof msg.id === "number" && (msg.kind === "create" || msg.kind === "get")) {
    const ask = { id: msg.id, kind: msg.kind, origin: at.origin, ts: Date.now(), options: msg.options || {} };
    chrome.storage.session.set({ [WEBAUTHN(at.tab)]: ask })
      .then(() => chrome.action.setBadgeText({ tabId: at.tab, text: "key" }))
      .then(() => chrome.action.openPopup({ windowId: sender.tab.windowId }).catch(() => {}))
      .then(() => send({ queued: true }), () => send({ fallback: true }));
    return true;
  } else if (msg.bw === "webauthn.cancel") {
    chrome.storage.session.get(WEBAUTHN(at.tab)).then((got) => {
      if (got[WEBAUTHN(at.tab)]?.id === msg.id) return chrome.storage.session.remove(WEBAUTHN(at.tab)).then(() => chrome.action.setBadgeText({ tabId: at.tab, text: "" }));
    }).catch(() => {});
  }
  return false;
});

// Tab badges reset on navigation, and a login submit usually navigates: re-apply after each load.
chrome.tabs.onUpdated.addListener((tabId, info) => {
  if (info.status !== "complete") return;
  chrome.storage.session.get(KEY(tabId))
    .then((got) => { if (got[KEY(tabId)]) return chrome.action.setBadgeText({ tabId, text: "1" }); })
    .catch(() => {});
});

chrome.tabs.onRemoved.addListener((tabId) => { chrome.storage.session.remove([KEY(tabId), WEBAUTHN(tabId)]).catch(() => {}); });

// Auto-lock: an extension page that writes session keys `bw.lock_at` (epoch ms) and `bw.lock_keys`
// (comma-separated session keys) gets those keys removed at that time, or as soon as the OS
// screen locks, even while no extension page is open.
const LOCK_ALARM = "bw.lock";
const lockNow = () => chrome.storage.session.get("bw.lock_keys")
  .then((got) => {
    const keys = String(got["bw.lock_keys"] || "").split(",").filter(Boolean);
    return chrome.storage.session.remove([...keys, "bw.lock_at", "bw.lock_keys"]);
  })
  .then(() => chrome.alarms.clear(LOCK_ALARM))
  .catch(() => {});

chrome.storage.onChanged.addListener((changes, area) => {
  if (area !== "session" || !changes["bw.lock_at"]) return;
  const when = changes["bw.lock_at"].newValue;
  if (typeof when === "number") chrome.alarms.create(LOCK_ALARM, { when: Math.max(when, Date.now() + 1000) });
  else chrome.alarms.clear(LOCK_ALARM).catch(() => {});
});
chrome.alarms.onAlarm.addListener((a) => { if (a.name === LOCK_ALARM) lockNow(); });
if (chrome.idle) chrome.idle.onStateChanged.addListener((state) => { if (state === "locked") lockNow(); });
