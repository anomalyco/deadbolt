/// Self-contained browser viewer for zero-knowledge Deadbolt Send links (`GET /s/:id`).
/// Never auto-fetches `POST /send/:id/open` on load so link unfurlers cannot burn 1-view Sends.
/// The decryption key stays exclusively in `window.location.hash` and decryption runs locally
/// via the zero-import `deadbolt.wasm` served at `/s/deadbolt.wasm`.

import { SEND_ID_RE } from "./send_do";

export const SEND_VIEW_RE = /^\/s\/([0-9a-f]{32})$/;

export const SEND_VIEW_HEADERS: Record<string, string> = {
  "content-type": "text/html; charset=utf-8",
  "content-security-policy":
    "default-src 'none'; script-src 'unsafe-inline' 'wasm-unsafe-eval'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  "referrer-policy": "no-referrer",
  "cache-control": "no-store",
  "x-content-type-options": "nosniff",
  "x-frame-options": "DENY",
};

const MARK_PATH =
  "M443.62 604.1C447.2 586.34 438.59 572.58 422.24 564.78C334.21 522.84 286.98 425.52 308.48 330.41C329.99 235.3 414.49 167.77 512 167.77C609.51 167.77 694.01 235.3 715.52 330.41C737.02 425.52 689.78 522.84 601.76 564.78C585.41 572.58 576.8 586.34 580.38 604.1L633.89 802.5C639.65 825.26 624.44 843.81 600.98 843.81H423.02C399.56 843.81 384.35 825.26 390.11 802.5L443.62 604.1ZM390.24 357.57H466.83C482.66 357.57 493.18 369.34 488.7 386.62C479.69 421.43 455.59 444.71 428.54 444.71C401.5 444.71 377.39 421.43 368.37 386.62C363.9 369.34 374.42 357.57 390.24 357.57ZM557.17 357.57H633.75C649.58 357.57 660.1 369.34 655.63 386.62C646.61 421.43 622.51 444.71 595.46 444.71C568.41 444.71 544.31 421.43 535.29 386.62C530.82 369.34 541.34 357.57 557.17 357.57Z";

export function renderSendViewerHtml(id: string): string {
  if (!SEND_ID_RE.test(id)) {
    throw new Error("invalid send id");
  }
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark">
<meta name="referrer" content="no-referrer">
<meta name="robots" content="noindex, nofollow">
<title>Deadbolt Send</title>
<style>
  :root {
    color-scheme: dark;
    --bg: #0B0B0B;
    --card: #191919;
    --surface: #111111;
    --border: #2E2E2E;
    --border-strong: #444448;
    --text: #F2F2F2;
    --muted: #9A9AA0;
    --ink: #0B0B0B;
    --radius: 10px;
  }
  * { box-sizing: border-box; }
  html, body { height: 100%; margin: 0; }
  body {
    background: var(--bg);
    color: var(--text);
    font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    -webkit-font-smoothing: antialiased;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 20px;
    line-height: 1.5;
  }
  main {
    width: 100%;
    max-width: 520px;
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    padding: 28px;
  }
  .brand {
    display: flex;
    align-items: center;
    gap: 12px;
    margin-bottom: 20px;
  }
  .brand svg { flex: 0 0 36px; display: block; }
  .brand-title { font-size: 16px; font-weight: 600; letter-spacing: -0.01em; margin: 0; }
  .brand-sub { font-size: 12px; color: var(--muted); font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; margin: 1px 0 0; }
  h1 { font-size: 20px; font-weight: 600; letter-spacing: -0.015em; margin: 0 0 8px; word-break: break-word; }
  p { margin: 0 0 18px; color: var(--muted); font-size: 14px; }
  .notice {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    padding: 12px 14px;
    font-size: 13px;
    color: var(--text);
    margin: 0 0 16px;
  }
  .notice.error { border-color: var(--border-strong); }
  label { display: block; font-size: 13px; color: var(--muted); margin: 0 0 6px; }
  input[type="password"] {
    width: 100%;
    background: var(--surface);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    padding: 11px 13px;
    font-size: 15px;
    font-family: inherit;
    outline: none;
    margin-bottom: 14px;
  }
  input[type="password"]:focus { border-color: var(--text); }
  .secret-box {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    padding: 14px;
    margin: 14px 0 16px;
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    font-size: 13px;
    line-height: 1.55;
    color: var(--text);
    white-space: pre-wrap;
    word-break: break-word;
    max-height: 55vh;
    overflow: auto;
    user-select: text;
  }
  .secret-box.masked { color: var(--muted); letter-spacing: 0.14em; user-select: none; }
  .actions { display: flex; flex-wrap: wrap; gap: 10px; }
  button {
    appearance: none;
    border-radius: var(--radius);
    padding: 11px 16px;
    font-size: 14px;
    font-weight: 600;
    font-family: inherit;
    cursor: pointer;
    border: 1px solid transparent;
    transition: opacity 0.12s ease, border-color 0.12s ease, background 0.12s ease;
  }
  button.primary { background: var(--text); color: var(--ink); }
  button.primary:hover:not(:disabled) { opacity: 0.9; }
  button.secondary { background: transparent; color: var(--text); border-color: var(--border); }
  button.secondary:hover:not(:disabled) { border-color: var(--border-strong); background: var(--surface); }
  button.full { width: 100%; }
  button:disabled { opacity: 0.45; cursor: not-allowed; }
  button:focus-visible { outline: 2px solid var(--text); outline-offset: 2px; }
  .meta { font-size: 12px; color: var(--muted); margin: 14px 0 0; }
  .spacer { flex: 1 1 auto; }
  [hidden] { display: none !important; }
  @media (max-width: 480px) {
    main { padding: 22px 18px; }
    .actions button { flex: 1 1 auto; }
    .spacer { display: none; }
  }
</style>
</head>
<body>
<main>
  <div class="brand">
    <svg xmlns="http://www.w3.org/2000/svg" width="36" height="36" viewBox="0 0 1024 1024" aria-hidden="true"><path fill-rule="evenodd" fill="#F2F2F2" d="${MARK_PATH}"/></svg>
    <div>
      <div class="brand-title">Deadbolt Send</div>
      <div class="brand-sub" id="send-id">${id}</div>
    </div>
  </div>

  <div id="status" class="notice error" role="alert" hidden></div>

  <section id="view-open">
    <h1>You received a secret</h1>
    <p>The decryption key stays in your browser's URL fragment and is never sent to this server.</p>
    <button id="open-btn" class="primary full" type="button">Open secret</button>
    <p class="meta">Nothing is retrieved until you click above.</p>
  </section>

  <section id="view-pw" hidden>
    <h1>Passphrase required</h1>
    <p>This secret is protected with an additional passphrase. Decryption happens locally in your browser.</p>
    <form id="pw-form" novalidate>
      <label for="pw-input">Passphrase</label>
      <input id="pw-input" type="password" autocomplete="off" spellcheck="false" required>
      <button id="pw-btn" class="primary full" type="submit">Decrypt</button>
    </form>
  </section>

  <section id="view-secret" hidden>
    <h1 id="secret-name"></h1>
    <pre id="secret-body" class="secret-box"></pre>
    <div class="actions">
      <button id="copy-btn" class="primary" type="button">Copy</button>
      <button id="toggle-btn" class="secondary" type="button" aria-pressed="false">Hide</button>
      <span class="spacer"></span>
      <button id="clear-btn" class="secondary" type="button">Clear &amp; close</button>
    </div>
    <p id="views-note" class="meta"></p>
  </section>

  <section id="view-done" hidden>
    <h1>Secret cleared</h1>
    <p>The secret and envelope have been cleared from memory. You can close this tab.</p>
  </section>
</main>
<script>
(() => {
  "use strict";
  const SEND_ID = "${id}";
  const B64URL_ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  const MAX_RESP_BYTES = 16 * 1024 * 1024;
  const enc = new TextEncoder();
  const dec = new TextDecoder("utf-8", { fatal: true });
  const decLossy = new TextDecoder("utf-8", { fatal: false });

  const $ = (s) => document.getElementById(s);
  const statusEl = $("status");
  const viewOpen = $("view-open");
  const viewPw = $("view-pw");
  const viewSecret = $("view-secret");
  const viewDone = $("view-done");
  const openBtn = $("open-btn");
  const pwForm = $("pw-form");
  const pwInput = $("pw-input");
  const pwBtn = $("pw-btn");
  const nameEl = $("secret-name");
  const bodyEl = $("secret-body");
  const copyBtn = $("copy-btn");
  const toggleBtn = $("toggle-btn");
  const clearBtn = $("clear-btn");
  const viewsNote = $("views-note");

  let fragKey = "";
  let cachedEnvB64Url = "";
  let cachedExpiresAt = 0n;
  let needsPassphrase = false;
  let viewsRemaining = null;
  let secretText = "";
  let isHidden = false;
  let copyTimer = 0;
  let wasmPromise = null;
  let activeWasm = null;

  function setStatus(msg) {
    if (!msg) { statusEl.hidden = true; statusEl.textContent = ""; return; }
    statusEl.textContent = msg;
    statusEl.hidden = false;
  }

  function showOnly(el) {
    viewOpen.hidden = el !== viewOpen;
    viewPw.hidden = el !== viewPw;
    viewSecret.hidden = el !== viewSecret;
    viewDone.hidden = el !== viewDone;
  }

  function isValidFragKey(s) {
    if (!/^[A-Za-z0-9_-]{43}$/.test(s)) return false;
    return (B64URL_ALPHA.indexOf(s.charAt(42)) & 3) === 0;
  }

  function b64ToBytes(s) {
    const bin = atob(s);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
    return out;
  }

  function b64urlToBytes(s) {
    let b = s.replace(/-/g, "+").replace(/_/g, "/");
    while (b.length % 4 !== 0) b += "=";
    return b64ToBytes(b);
  }

  function loadWasm() {
    if (!wasmPromise) {
      const next = fetch("/s/deadbolt.wasm", { credentials: "omit" })
        .then((r) => {
          if (!r.ok) throw new Error("Failed to load decryption module (" + r.status + ").");
          return r.arrayBuffer();
        })
        .then((buf) => WebAssembly.instantiate(buf, {}))
        .then(({ instance }) => {
          const e = instance.exports;
          if (!e || !(e.memory instanceof WebAssembly.Memory) || typeof e.dbw_call !== "function" ||
              typeof e.blood_alloc !== "function" || typeof e.blood_free !== "function") {
            throw new Error("Decryption module is missing required exports.");
          }
          if (typeof e.__wasm_call_ctors === "function") e.__wasm_call_ctors();
          activeWasm = e;
          return e;
        })
        .catch((err) => { if (wasmPromise === next) wasmPromise = null; throw err; });
      wasmPromise = next;
    }
    return wasmPromise;
  }

  function dbwCall(e, req) {
    let trapped = false;
    let failed = false;
    const retire = () => {
      trapped = true;
      if (activeWasm === e) { activeWasm = null; wasmPromise = null; }
    };
    const alloc = (sz, al) => {
      let p;
      try { p = e.blood_alloc(sz, al) >>> 0; } catch (err) { retire(); throw err; }
      if (!p) throw new Error("Out of memory in decryption module.");
      return p;
    };
    const wipe = (p, sz) => {
      if (!p || p < 0 || sz < 0 || p + sz > e.memory.buffer.byteLength) return;
      new Uint8Array(e.memory.buffer, p, sz).fill(0);
    };
    const free = (p, sz, suppress) => {
      if (!p || trapped) return;
      try { e.blood_free(p, sz); } catch (err) { retire(); if (!suppress) throw err; }
    };
    const reqBytes = enc.encode(JSON.stringify(req));
    const reqLen = reqBytes.byteLength;
    const reqAlloc = Math.max(1, reqLen);
    let reqPtr = 0, wrPtr = 0, outPtr = 0, outCap = 0;
    try {
      reqPtr = alloc(reqAlloc, 1);
      wrPtr = alloc(8, 8);
      if (reqLen > 0) new Uint8Array(e.memory.buffer, reqPtr, reqLen).set(reqBytes);
      reqBytes.fill(0);
      let cap = Math.max(65536, Math.min(reqLen + 16384, MAX_RESP_BYTES));
      for (let attempt = 0; attempt < 2; attempt += 1) {
        outCap = cap;
        outPtr = alloc(outCap, 1);
        new DataView(e.memory.buffer, wrPtr, 8).setBigUint64(0, 0n, true);
        let rc;
        try { rc = e.dbw_call(reqPtr, reqLen, outPtr, outCap, wrPtr); } catch (err) { retire(); throw err; }
        const written = Number(new DataView(e.memory.buffer, wrPtr, 8).getBigUint64(0, true));
        if (rc === 0) {
          if (written < 0 || written > outCap) throw new Error("Invalid decryption response length.");
          const copy = new Uint8Array(written);
          copy.set(new Uint8Array(e.memory.buffer, outPtr, written));
          const prevPtr = outPtr, prevCap = outCap;
          outPtr = 0; outCap = 0;
          wipe(prevPtr, prevCap);
          try { free(prevPtr, prevCap, false); return JSON.parse(dec.decode(copy)); } finally { copy.fill(0); }
        }
        if (rc === 2 && written > cap && written <= MAX_RESP_BYTES) {
          const prevPtr = outPtr, prevCap = outCap;
          outPtr = 0; outCap = 0;
          wipe(prevPtr, prevCap);
          free(prevPtr, prevCap, false);
          cap = written;
          continue;
        }
        throw new Error("Decryption module returned status " + rc + ".");
      }
      throw new Error("Decryption response exceeded buffer limit.");
    } catch (err) {
      failed = true;
      throw err;
    } finally {
      reqBytes.fill(0);
      wipe(outPtr, outCap);
      wipe(wrPtr, 8);
      wipe(reqPtr, reqAlloc);
      free(outPtr, outCap, failed);
      free(wrPtr, 8, failed);
      free(reqPtr, reqAlloc, failed);
    }
  }

  function nextPaint() {
    return new Promise((resolve) => requestAnimationFrame(() => setTimeout(resolve, 0)));
  }

  function formatViewsNote(n) {
    if (n === 0) return "This secret has been burned and cannot be opened again.";
    if (n === 1) return "1 view remaining before this secret is burned.";
    if (typeof n === "number" && n > 1) return n + " views remaining before this secret is burned.";
    return "";
  }

  async function decryptLocal(passphrase) {
    const wasm = await loadWasm();
    const nowSecs = Math.floor(Date.now() / 1000);
    if (cachedExpiresAt > 0n && BigInt(nowSecs) >= cachedExpiresAt) {
      setStatus("This link has expired.");
      showOnly(null);
      return;
    }
    const req = {
      op: "send_open",
      link: window.location.origin + "/s/" + SEND_ID + "#" + fragKey,
      envelope_b64url: cachedEnvB64Url,
      now_secs: nowSecs,
    };
    if (passphrase !== null) req.passphrase = passphrase;
    const res = dbwCall(wasm, req);
    if (!res || !res.ok) {
      if (!needsPassphrase && res && res.error === "authentication failed") {
        setStatus("Unable to decrypt. Check that the full link (including the #fragment) was copied.");
      } else if (needsPassphrase) {
        setStatus("Incorrect passphrase or decryption failed.");
        showOnly(viewPw);
        pwInput.focus();
        pwInput.select();
      } else {
        setStatus("Unable to decrypt secret (" + ((res && res.error) || "unknown error") + ").");
      }
      return;
    }
    const bodyBytes = b64urlToBytes(String(res.body_b64url || ""));
    try {
      secretText = decLossy.decode(bodyBytes);
    } finally {
      bodyBytes.fill(0);
    }
    pwInput.value = "";
    cachedEnvB64Url = "";
    isHidden = false;
    nameEl.textContent = (typeof res.name === "string" && res.name.length > 0) ? res.name : "Shared secret";
    bodyEl.textContent = secretText;
    bodyEl.classList.remove("masked");
    toggleBtn.textContent = "Hide";
    toggleBtn.setAttribute("aria-pressed", "false");
    viewsNote.textContent = formatViewsNote(viewsRemaining);
    setStatus("");
    showOnly(viewSecret);
  }

  function checkFragment() {
    const raw = window.location.hash.slice(1);
    if (!isValidFragKey(raw)) {
      fragKey = "";
      if (!viewOpen.hidden) {
        openBtn.disabled = true;
        setStatus("Missing decryption key in URL fragment.");
      }
      return false;
    }
    fragKey = raw;
    if (!viewOpen.hidden) {
      openBtn.disabled = false;
      setStatus("");
    }
    return true;
  }

  openBtn.addEventListener("click", async () => {
    if (!checkFragment()) return;
    openBtn.disabled = true;
    setStatus("");
    try {
      if (cachedEnvB64Url) {
        openBtn.textContent = "Decrypting\u2026";
        await nextPaint();
        await decryptLocal(null);
        return;
      }
      openBtn.textContent = "Opening\u2026";
      const resp = await fetch("/send/" + SEND_ID + "/open", {
        method: "POST",
        cache: "no-store",
        credentials: "omit",
      });
      if (resp.status === 404 || resp.status === 410) {
        setStatus("This link has expired or already been viewed.");
        showOnly(null);
        return;
      }
      if (resp.status === 429) {
        setStatus("Too many requests. Please wait a moment and try again.");
        openBtn.disabled = false;
        openBtn.textContent = "Open secret";
        return;
      }
      if (!resp.ok) {
        setStatus("Unable to retrieve secret (HTTP " + resp.status + ").");
        openBtn.disabled = false;
        openBtn.textContent = "Open secret";
        return;
      }
      const data = await resp.json();
      if (!data || typeof data.blob_b64 !== "string" || data.blob_b64.length === 0) {
        setStatus("Received an invalid response from the server.");
        showOnly(null);
        return;
      }
      viewsRemaining = typeof data.views_remaining === "number" ? data.views_remaining : null;
      const blobB64 = data.blob_b64.trim();
      const envBytes = b64ToBytes(blobB64);
      let hp = 0;
      try {
        if (envBytes.length < 78 || envBytes[0] !== 0x44 || envBytes[1] !== 0x42 ||
            envBytes[2] !== 0x53 || envBytes[3] !== 0x44 || envBytes[4] !== 1 ||
            (envBytes[33] !== 0 && envBytes[33] !== 1)) {
          setStatus("This secret envelope is corrupt.");
          showOnly(null);
          return;
        }
        cachedExpiresAt = new DataView(envBytes.buffer, envBytes.byteOffset, envBytes.byteLength).getBigUint64(25, true);
        hp = envBytes[33];
      } finally {
        envBytes.fill(0);
      }
      cachedEnvB64Url = blobB64.replace(/\\+/g, "-").replace(/\\//g, "_").replace(/=+$/g, "");
      needsPassphrase = hp === 1;
      if (needsPassphrase) {
        showOnly(viewPw);
        pwInput.focus();
        loadWasm().catch(() => {});
        return;
      }
      openBtn.textContent = "Decrypting\u2026";
      await nextPaint();
      await decryptLocal(null);
      if (!viewOpen.hidden && cachedEnvB64Url) {
        openBtn.disabled = false;
        openBtn.textContent = "Retry decrypt";
      }
    } catch (err) {
      setStatus((err && err.message) ? err.message : "Unable to open secret.");
      openBtn.disabled = false;
      openBtn.textContent = cachedEnvB64Url ? "Retry decrypt" : "Open secret";
    }
  });

  pwForm.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    if (!cachedEnvB64Url) return;
    pwBtn.disabled = true;
    pwBtn.textContent = "Decrypting\u2026";
    setStatus("");
    try {
      await nextPaint();
      await decryptLocal(pwInput.value);
    } catch (err) {
      setStatus((err && err.message) ? err.message : "Decryption failed.");
    } finally {
      pwBtn.disabled = false;
      pwBtn.textContent = "Decrypt";
    }
  });

  copyBtn.addEventListener("click", async () => {
    if (!secretText && secretText !== "") return;
    try {
      if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
        await navigator.clipboard.writeText(secretText);
      } else {
        const ta = document.createElement("textarea");
        ta.value = secretText;
        ta.setAttribute("readonly", "");
        ta.style.position = "fixed";
        ta.style.opacity = "0";
        document.body.appendChild(ta);
        ta.select();
        document.execCommand("copy");
        ta.value = "";
        document.body.removeChild(ta);
      }
      copyBtn.textContent = "Copied";
      clearTimeout(copyTimer);
      copyTimer = setTimeout(() => { copyBtn.textContent = "Copy"; }, 2000);
    } catch {
      setStatus("Could not copy automatically. Select the text and copy manually.");
    }
  });

  toggleBtn.addEventListener("click", () => {
    isHidden = !isHidden;
    if (isHidden) {
      bodyEl.textContent = "\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022";
      bodyEl.classList.add("masked");
      toggleBtn.textContent = "Show";
      toggleBtn.setAttribute("aria-pressed", "true");
    } else {
      bodyEl.textContent = secretText;
      bodyEl.classList.remove("masked");
      toggleBtn.textContent = "Hide";
      toggleBtn.setAttribute("aria-pressed", "false");
    }
  });

  clearBtn.addEventListener("click", () => {
    clearTimeout(copyTimer);
    fragKey = "";
    cachedEnvB64Url = "";
    cachedExpiresAt = 0n;
    secretText = "";
    viewsRemaining = null;
    nameEl.textContent = "";
    bodyEl.textContent = "";
    viewsNote.textContent = "";
    pwInput.value = "";
    setStatus("");
    showOnly(viewDone);
    try { window.close(); } catch {}
  });

  window.addEventListener("hashchange", checkFragment);
  checkFragment();
})();
</script>
</body>
</html>
`;
}