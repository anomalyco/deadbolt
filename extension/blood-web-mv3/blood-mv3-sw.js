// blood-mv3-sw.js: service worker for blood-web MV3 extensions. App-agnostic.
// Keeps the latest top-frame capture per tab in chrome.storage.session, keyed "bw.capture.<tabId>",
// with the origin taken from the sender. Badges the tab so the user knows an offer is waiting.
const KEY = (tabId) => "bw.capture." + tabId;

chrome.runtime.onMessage.addListener((msg, sender) => {
  if (!msg || msg.bw !== "capture" || sender.id !== chrome.runtime.id) return false;
  const tab = sender.tab;
  if (!tab || typeof tab.id !== "number" || sender.frameId !== 0 || !sender.url) return false;
  let origin;
  try { origin = new URL(sender.url).origin; } catch { return false; }
  if (!/^https?:/.test(origin) || !Array.isArray(msg.fields)) return false;
  const fields = msg.fields.slice(0, 64);
  chrome.storage.session.set({ [KEY(tab.id)]: { origin, ts: Date.now(), fields } })
    .then(() => chrome.action.setBadgeText({ tabId: tab.id, text: "1" }))
    .catch(() => {});
  return false;
});

// Tab badges reset on navigation, and a login submit usually navigates: re-apply after each load.
chrome.tabs.onUpdated.addListener((tabId, info) => {
  if (info.status !== "complete") return;
  chrome.storage.session.get(KEY(tabId))
    .then((got) => { if (got[KEY(tabId)]) return chrome.action.setBadgeText({ tabId, text: "1" }); })
    .catch(() => {});
});

chrome.tabs.onRemoved.addListener((tabId) => { chrome.storage.session.remove(KEY(tabId)).catch(() => {}); });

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
