// blood-mv3-content.js: top-frame content runtime for blood-web MV3 extensions. App-agnostic.
// scan -> input descriptors; fill -> set values by index after an origin re-check;
// submits of forms holding a non-empty password input -> {bw:"capture"} to the service worker;
// WebAuthn calls from blood-mv3-page.js (private MessagePort) -> {bw:"webauthn"} to the service
// worker, answered by the popup with {bw:"webauthn.reply"} after an origin re-check.
(() => {
  if (globalThis.__bwMv3Content) return;
  globalThis.__bwMv3Content = true;
  if (window.top !== window) return;

  let scanned = [];
  let token = 0;

  // WebAuthn relay. The page hook keeps the first port offered, before any page script runs.
  const calls = new Map();
  const channel = new MessageChannel();
  window.postMessage({ bw: "webauthn-port" }, location.origin === "null" ? "*" : location.origin, [channel.port2]);
  const pagePort = channel.port1;
  pagePort.onmessage = (m) => {
    const { id, op, payload, timeout } = m.data || {};
    if (typeof id !== "number") return;
    if (op === "cancel") {
      clearTimeout(calls.get(id));
      calls.delete(id);
      try { chrome.runtime.sendMessage({ bw: "webauthn.cancel", id }).catch(() => {}); } catch {}
      return;
    }
    if (op !== "create" && op !== "get") return;
    const ms = Math.min(Math.max(timeout || 300000, 60000), 600000);
    calls.set(id, setTimeout(() => answer({ id, ok: false, error: { name: "NotAllowedError" } }), ms));
    try {
      chrome.runtime.sendMessage({ bw: "webauthn", id, kind: op, options: payload }).then(
        (r) => { if (r?.fallback) answer({ id, fallback: true }); },
        () => answer({ id, fallback: true }),
      );
    } catch { answer({ id, fallback: true }); }
  };
  function answer(reply) {
    if (!calls.has(reply.id)) return;
    clearTimeout(calls.get(reply.id));
    calls.delete(reply.id);
    pagePort.postMessage(reply);
  }

  function visible(el) {
    if (el.disabled || el.readOnly || el.hidden || el.type === "hidden") return false;
    if (el.getAttribute("aria-hidden") === "true") return false;
    const cs = getComputedStyle(el);
    if (cs.display === "none" || cs.visibility === "hidden" || cs.opacity === "0") return false;
    const r = el.getBoundingClientRect();
    return r.width > 1 && r.height > 1 && r.right > 0 && r.bottom > 0;
  }

  function labelOf(el) {
    if (el.labels && el.labels.length) return el.labels[0].textContent.trim().slice(0, 80);
    return (el.getAttribute("aria-label") || "").slice(0, 80);
  }

  function describe(el, i, forms, withValue) {
    const form = el.form ? forms.indexOf(el.form) : -1;
    let action = "";
    if (el.form) {
      const raw = (el.form.getAttribute("action") || "").trim();
      if (raw && !raw.startsWith("#")) { try { action = new URL(raw, location.href).href; } catch { action = "invalid:"; } }
    }
    const d = {
      i, type: (el.type || "text").toLowerCase(), name: el.name || "", id: el.id || "",
      autocomplete: (el.getAttribute("autocomplete") || "").toLowerCase(),
      placeholder: el.placeholder || "", label: labelOf(el), visible: visible(el), form, action,
    };
    if (withValue) d.value = el.value || "";
    return d;
  }

  function snapshot(withValue, only) {
    const inputs = Array.from(document.querySelectorAll("input"));
    const forms = Array.from(document.forms);
    const fields = [];
    inputs.forEach((el, i) => { if (!only || only(el)) fields.push(describe(el, i, forms, withValue)); });
    return { inputs, fields };
  }

  function setValue(el, value) {
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set;
    el.focus();
    setter.call(el, value);
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  }

  chrome.runtime.onMessage.addListener((msg, sender, send) => {
    if (!sender || sender.id !== chrome.runtime.id || sender.tab !== undefined) return false;
    if (!msg || typeof msg.bw !== "string") return false;
    if (msg.bw === "scan") {
      const s = snapshot(false);
      scanned = s.inputs;
      token += 1;
      send({ origin: location.origin, token, fields: s.fields });
    } else if (msg.bw === "fill") {
      if (msg.origin !== location.origin) { send({ ok: false, error: "origin mismatch" }); return false; }
      if (msg.token !== token) { send({ ok: false, error: "page changed" }); return false; }
      let filled = 0;
      for (const s of msg.sets || []) {
        const el = scanned[s.i];
        if (!el || !el.isConnected) continue;
        setValue(el, String(s.value));
        filled += 1;
      }
      send({ ok: true, filled });
    } else if (msg.bw === "webauthn.reply") {
      if (msg.origin !== location.origin) { send({ ok: false, error: "origin mismatch" }); return false; }
      answer({ id: msg.id, ok: !!msg.ok, fallback: !!msg.fallback, result: msg.result, error: msg.error });
      send({ ok: true });
    }
    return false;
  });

  let lastCapture = "";
  function capture(scope) {
    const pw = Array.from(scope.querySelectorAll("input[type=password]")).some((el) => el.value);
    if (!pw) return;
    const inScope = (el) => scope === document || el.form === scope || scope.contains(el);
    const s = snapshot(true, (el) => inScope(el) && /^(|text|email|tel|password|username)$/i.test(el.type || ""));
    const key = JSON.stringify(s.fields.map((f) => f.value));
    if (key === lastCapture) return;
    lastCapture = key;
    try { chrome.runtime.sendMessage({ bw: "capture", fields: s.fields }).catch(() => {}); } catch {}
  }

  document.addEventListener("submit", (ev) => capture(ev.target instanceof HTMLFormElement ? ev.target : document), true);
  document.addEventListener("click", (ev) => {
    const b = ev.target instanceof Element ? ev.target.closest("button, input[type=submit], input[type=button], [role=button]") : null;
    if (b) capture(b.form || b.closest("form") || document);
  }, true);
  document.addEventListener("keydown", (ev) => {
    if (ev.key === "Enter" && ev.target instanceof HTMLInputElement) capture(ev.target.form || document);
  }, true);
})();
