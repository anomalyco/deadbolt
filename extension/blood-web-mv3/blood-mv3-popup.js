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

  // WebRTC lives in the offscreen document (blood-mv3-offscreen.js); one port per page, and the
  // page's island gets the port's events as unsolicited replies tagged "rtc.ev".
  const OFFSCREEN = "blood-mv3-offscreen.html";
  let rtcPort = null, rtcEvents = null;
  async function rtc(cmd) {
    if (!rtcPort) {
      if (!(await chrome.offscreen.hasDocument())) {
        await chrome.offscreen.createDocument({ url: OFFSCREEN, reasons: ["WEB_RTC"], justification: "Direct sync connections to your other devices" })
          .catch((e) => { if (!/single offscreen/i.test(String(e?.message ?? e))) throw e; });
      }
      rtcPort = chrome.runtime.connect({ name: "bw.rtc" });
      rtcPort.onMessage.addListener((ev) => rtcEvents?.(ev));
      rtcPort.onDisconnect.addListener(() => { rtcPort = null; });
    }
    rtcPort.postMessage(cmd);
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
      case "rtc":
        await rtc(req.cmd);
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
    if (req.op === "rtc") rtcEvents = (ev) => reply(JSON.stringify({ tag: "rtc.ev", ok: true, value: ev, rand: entropy(), now: Date.now() }));
    run(req).then(
      // rtc commands are fire-and-forget; only failures come back.
      (value) => { if (req.op !== "rtc") done({ ok: true, value: value ?? null }); },
      (err) => done({ ok: false, error: String(err?.message ?? err) }),
    );
  }

  (window.__bw_caps ||= {}).audio = bridge;
})();
