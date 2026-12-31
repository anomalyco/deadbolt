// blood-mv3-popup.js: chrome.* bridge for blood-web islands on MV3 extension pages.
// App-agnostic. Requests are UTF-8 JSON {op, tag, ...}; replies are JSON {tag, ok, value|error, rand, now}.
(() => {
  const td = new TextDecoder();
  const CONTENT = "blood-mv3-content.js";
  const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
  const entropy = () => { const b = new Uint8Array(32); crypto.getRandomValues(b); const h = hex(b); b.fill(0); return h; };
  const area = (name) => (name === "session" ? chrome.storage.session : chrome.storage.local);
  chrome.storage.local.setAccessLevel?.({ accessLevel: "TRUSTED_CONTEXTS" }).catch(() => {});

  async function tabSend(tabId, msg) {
    const opts = { frameId: 0 };
    try {
      return await chrome.tabs.sendMessage(tabId, msg, opts);
    } catch {
      await chrome.scripting.executeScript({ target: { tabId, frameIds: [0] }, files: [CONTENT] });
      return await chrome.tabs.sendMessage(tabId, msg, opts);
    }
  }

  async function run(req) {
    switch (req.op) {
      case "tab": {
        const [t] = await chrome.tabs.query({ active: true, currentWindow: true });
        return t ? { id: t.id ?? -1, url: t.url ?? "" } : { id: -1, url: "" };
      }
      case "local.get": case "session.get":
        return await area(req.op.split(".")[0]).get(req.keys);
      case "local.set": case "session.set":
        await area(req.op.split(".")[0]).set(req.items);
        return {};
      case "local.remove": case "session.remove":
        await area(req.op.split(".")[0]).remove(req.keys);
        return {};
      case "tab.send":
        return (await tabSend(req.tab, req.msg)) ?? null;
      case "badge":
        await chrome.action.setBadgeText({ tabId: req.tab, text: req.text });
        return {};
      case "close":
        setTimeout(() => window.close(), req.delay ?? 0);
        return {};
      default:
        throw new Error("unknown op " + req.op);
    }
  }

  function bridge(data, reply) {
    let req;
    try { req = JSON.parse(td.decode(data)); } catch { return; }
    const done = (body) => reply(JSON.stringify({ tag: req.tag ?? "", rand: entropy(), now: Date.now(), ...body }));
    run(req).then(
      (value) => done({ ok: true, value: value ?? null }),
      (err) => done({ ok: false, error: String(err?.message ?? err) }),
    );
  }

  (window.__bw_caps ||= {}).audio = bridge;
})();
