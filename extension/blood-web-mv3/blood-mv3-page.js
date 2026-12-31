// blood-mv3-page.js: page-world (content_scripts world MAIN) WebAuthn hook for blood-web MV3 extensions.
// It must be JS: only a script in the page's own world, run before the page's scripts, can stand in
// for navigator.credentials. It decides nothing. It serializes the page's publicKey options, hands
// them to the isolated content runtime over a private MessagePort, and turns the answer back into a
// PublicKeyCredential. {fallback} answers, unsupported options and conditional (autofill) calls go
// to the browser's own WebAuthn.
(() => {
  const proto = globalThis.CredentialsContainer?.prototype;
  const mark = Symbol.for("bw.mv3.webauthn");
  if (!proto || proto[mark] || window.top !== window) return;
  Object.defineProperty(proto, mark, { value: true });

  let port = null;
  let seq = 0;
  const waiting = new Map();
  const NAMES = new Set(["NotAllowedError", "InvalidStateError", "SecurityError", "AbortError", "NotSupportedError"]);

  window.addEventListener("message", function accept(ev) {
    if (!ev.isTrusted || port || ev.source !== window || ev.data?.bw !== "webauthn-port" || !ev.ports?.[0]) return;
    ev.stopImmediatePropagation();
    window.removeEventListener("message", accept, true);
    port = ev.ports[0];
    port.onmessage = (m) => {
      const w = waiting.get(m.data?.id);
      if (!w) return;
      waiting.delete(m.data.id);
      w(m.data);
    };
  }, true);

  const b64u = (buf) => {
    const b = buf instanceof ArrayBuffer ? new Uint8Array(buf) : new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
    let s = "";
    for (const x of b) s += String.fromCharCode(x);
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  };
  const unb64u = (s) => {
    const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (s.length % 4)) % 4));
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out.buffer;
  };
  const ids = (list) => Array.from(list || [], (c) => b64u(c.id));

  function serialize(kind, pk) {
    if (kind === "create") {
      if (!Array.from(pk.pubKeyCredParams || []).some((p) => p.alg === -7)) return null;
      return { rp_id: pk.rp?.id || "", rp_name: pk.rp?.name || "", user_id: b64u(pk.user.id), user_name: pk.user.name || "",
        user_display: pk.user.displayName || "", challenge: b64u(pk.challenge), exclude: ids(pk.excludeCredentials) };
    }
    return { rp_id: pk.rpId || "", challenge: b64u(pk.challenge), allow: ids(pk.allowCredentials) };
  }

  function define(o, props) {
    for (const [k, v] of Object.entries(props)) Object.defineProperty(o, k, { value: v, enumerable: true, configurable: true });
    return o;
  }

  function credential(kind, r) {
    const cd = unb64u(r.clientDataJSON);
    const auth = unb64u(r.authenticatorData);
    let response, json;
    if (kind === "create") {
      const pub = unb64u(r.publicKey);
      response = define(Object.create(globalThis.AuthenticatorAttestationResponse?.prototype ?? Object.prototype), {
        clientDataJSON: cd, attestationObject: unb64u(r.attestationObject), getTransports: () => ["internal", "hybrid"],
        getAuthenticatorData: () => auth.slice(0), getPublicKey: () => pub.slice(0), getPublicKeyAlgorithm: () => -7 });
      json = { clientDataJSON: r.clientDataJSON, attestationObject: r.attestationObject, authenticatorData: r.authenticatorData,
        publicKey: r.publicKey, publicKeyAlgorithm: -7, transports: ["internal", "hybrid"] };
    } else {
      response = define(Object.create(globalThis.AuthenticatorAssertionResponse?.prototype ?? Object.prototype), {
        clientDataJSON: cd, authenticatorData: auth, signature: unb64u(r.signature), userHandle: r.userHandle ? unb64u(r.userHandle) : null });
      json = { clientDataJSON: r.clientDataJSON, authenticatorData: r.authenticatorData, signature: r.signature, userHandle: r.userHandle || null };
    }
    return define(Object.create(globalThis.PublicKeyCredential?.prototype ?? Object.prototype), {
      id: r.credentialId, rawId: unb64u(r.credentialId), type: "public-key", response, authenticatorAttachment: "platform",
      getClientExtensionResults: () => ({}),
      toJSON: () => ({ id: r.credentialId, rawId: r.credentialId, type: "public-key", authenticatorAttachment: "platform", clientExtensionResults: {}, response: json }),
    });
  }

  function hook(kind, original) {
    return function (options) {
      const pk = options?.publicKey;
      if (!pk || !port || !window.isSecureContext || options.mediation === "conditional") return original.call(this, options);
      let payload;
      try { payload = serialize(kind, pk); } catch { payload = null; }
      if (!payload) return original.call(this, options);
      const signal = options.signal;
      if (signal?.aborted) return Promise.reject(signal.reason ?? new DOMException("The operation was aborted.", "AbortError"));
      const self = this;
      return new Promise((resolve, reject) => {
        const id = ++seq;
        const abort = () => {
          waiting.delete(id);
          port.postMessage({ id, op: "cancel" });
          reject(signal.reason ?? new DOMException("The operation was aborted.", "AbortError"));
        };
        waiting.set(id, (m) => {
          signal?.removeEventListener("abort", abort);
          if (m.fallback) return resolve(original.call(self, options));
          if (m.ok) return resolve(credential(kind, m.result));
          const name = NAMES.has(m.error?.name) ? m.error.name : "NotAllowedError";
          reject(new DOMException(m.error?.message || "The operation either timed out or was not allowed.", name));
        });
        signal?.addEventListener("abort", abort, { once: true });
        port.postMessage({ id, op: kind, timeout: pk.timeout || 0, payload });
      });
    };
  }

  for (const kind of ["create", "get"]) {
    const original = proto[kind];
    if (typeof original === "function") Object.defineProperty(proto, kind, { value: hook(kind, original), writable: true, configurable: true });
  }
})();
