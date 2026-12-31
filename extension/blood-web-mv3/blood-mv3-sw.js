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
