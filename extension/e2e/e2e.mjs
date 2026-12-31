// End-to-end check of the unpacked extension in headless Chromium over raw CDP (no npm).
// Usage: bun extension/e2e/e2e.mjs [dist]   (CHROME_BIN: a Chromium that still honors --load-extension)
// Creates a vault, adds/edits an item, fills a login page, saves/updates logins from submits,
// creates and signs in with a passkey, and falls back to the browser's WebAuthn. With a CLI
// (DEADBOLT_CLI, default .build/deadbolt) it also erases the vault, joins a CLI vault with a
// four-word code over blood-p2p (DEADBOLT_RELAY, default the dev relay) and syncs both ways.
// E2E_NO_NET=1 skips that part. Sync must run over a direct WebRTC DataChannel (offscreen document);
// with E2E_UDP_BLOCKED=1 Chromium gets no UDP for WebRTC and sync must fall back to the relay.
// E2E_ONLY_SYNC=1 skips the vault UI checks and goes straight to pairing and sync.
import { mkdtempSync, mkdirSync, readFileSync, rmSync, existsSync, writeFileSync } from "node:fs";
import { spawn } from "node:child_process";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

const dist = resolve(process.argv[2] || "extension/dist");
// UDP blocked in the browser (WebRTC gets no UDP at all), or on the CLI's side (`listen --relay-only`).
const UDP_BLOCKED = !!process.env.E2E_UDP_BLOCKED || !!process.env.E2E_CLI_RELAY_ONLY;
const CHROME = process.env.CHROME_BIN || "chromium";
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const page = (body) => new Response("<!doctype html><meta charset=utf-8>" + body, { headers: { "content-type": "text/html" } });
const server = Bun.serve({ port: 0, async fetch(req) {
  const u = new URL(req.url);
  if (u.pathname === "/login") {
    return page('<title>Login</title><form id=f method=post action="/done"><input name=user id=user autocomplete=username><input type=password name=pass id=pass><button id=go>Sign in</button></form><input id=search name=q placeholder=Search>');
  }
  if (u.pathname === "/done") return page("<p id=ok>welcome</p>");
  return new Response("nope", { status: 404 });
}});
const site = "http://localhost:" + server.port;
const otherSite = "http://127.0.0.1:" + server.port;

const profile = mkdtempSync(join(tmpdir(), "deadbolt-e2e-"));
if (process.env.E2E_UDP_BLOCKED) {
  // The profile pref behind chrome.privacy.network.webRTCIPHandlingPolicy: no non-proxied UDP.
  mkdirSync(join(profile, "Default"), { recursive: true });
  writeFileSync(join(profile, "Default", "Preferences"), JSON.stringify({ webrtc: { ip_handling_policy: "disable_non_proxied_udp" } }));
}
const proc = Bun.spawn([CHROME, "--headless=new", "--remote-debugging-port=0", "--user-data-dir=" + profile,
  "--no-first-run", "--no-default-browser-check", "--disable-gpu",
  "--disable-features=DisableLoadExtensionCommandLineSwitch",
  ...(process.env.CI ? ["--no-sandbox"] : []),
  "--disable-extensions-except=" + dist, "--load-extension=" + dist, "about:blank"], { stdout: "ignore", stderr: "pipe" });
let chromeErr = "";
(async () => { for await (const c of proc.stderr) chromeErr = (chromeErr + new TextDecoder().decode(c)).slice(-4000); })();

let ws, nextId = 1;
const pending = new Map();
const waiters = [];
function send(method, params = {}, sessionId) {
  const id = nextId++;
  ws.send(JSON.stringify({ id, method, params, sessionId }));
  return new Promise((res, rej) => pending.set(id, { res, rej, method }));
}
function onEvent(pred) { return new Promise((res) => waiters.push({ pred, res })); }

async function connect() {
  const portFile = join(profile, "DevToolsActivePort");
  for (let i = 0; i < 600 && !existsSync(portFile) && proc.exitCode === null; i++) await sleep(100);
  if (!existsSync(portFile)) throw new Error("chromium did not start (exit " + proc.exitCode + "):\n" + chromeErr);
  const [port, path] = readFileSync(portFile, "utf8").trim().split("\n");
  ws = new WebSocket("ws://127.0.0.1:" + port + path);
  ws.onmessage = (ev) => {
    const m = JSON.parse(ev.data);
    if (m.id && pending.has(m.id)) {
      const p = pending.get(m.id); pending.delete(m.id);
      m.error ? p.rej(new Error(p.method + ": " + m.error.message)) : p.res(m.result);
    } else if (m.method) {
      for (let i = waiters.length - 1; i >= 0; i--) if (waiters[i].pred(m)) { waiters[i].res(m); waiters.splice(i, 1); }
    }
  };
  await new Promise((r) => (ws.onopen = r));
  await send("Target.setDiscoverTargets", { discover: true });
}

async function targets() { return (await send("Target.getTargets")).targetInfos; }
async function waitTarget(pred, ms = 10000) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    const t = (await targets()).find(pred);
    if (t) return t;
    await sleep(100);
  }
  throw new Error("target not found");
}
async function attach(targetId) {
  const { sessionId } = await send("Target.attachToTarget", { targetId, flatten: true });
  await send("Runtime.enable", {}, sessionId).catch(() => {});
  return sessionId;
}
async function evaluate(session, expr) {
  const r = await send("Runtime.evaluate", { expression: expr, awaitPromise: true, returnByValue: true }, session);
  if (r.exceptionDetails) throw new Error("eval failed: " + (r.exceptionDetails.exception?.description || r.exceptionDetails.text));
  return r.result.value;
}

let sw, tabTarget, tabSession, lastPopup;
async function openTab(url) {
  const { targetId } = await send("Target.createTarget", { url });
  tabTarget = targetId;
  tabSession = await attach(targetId);
  await waitFor(tabSession, "document.readyState === 'complete' && !!document.body");
}
async function waitFor(session, expr, ms = 15000) {
  const end = Date.now() + ms;
  let last;
  while (Date.now() < end) {
    try { last = await evaluate(session, expr); if (last) return last; } catch (e) { last = e.message; }
    await sleep(100);
  }
  throw new Error("timed out waiting for " + expr + " (last: " + last + ")");
}

// Popup helpers. Inputs are driven the way a user would: native value setter + input event.
const H = `
  window.__t = (name, v) => { const el = document.querySelector('[name="' + name + '"]'); if (!el) throw new Error('no input ' + name);
    const proto = el.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
    Object.getOwnPropertyDescriptor(proto, 'value').set.call(el, v); el.dispatchEvent(new Event('input', { bubbles: true })); return true; };
  window.__click = (text) => { const b = Array.from(document.querySelectorAll('button')).find((x) => x.textContent.trim() === text);
    if (!b) throw new Error('no button ' + text); b.click(); return true; };
  window.__text = () => document.body.textContent;
  true`;

async function openPopup() {
  await send("Target.activateTarget", { targetId: tabTarget });
  await evaluate(sw, "chrome.action.openPopup().then(() => true)");
  const t = await waitTarget((t) => t.url.endsWith("/popup.html"));
  const s = await attach(t.targetId);
  await waitFor(s, "document.querySelector('[data-bw-hydrated]') && !document.body.innerText.includes('Loading')");
  await evaluate(s, H);
  lastPopup = s;
  return { s, id: t.targetId };
}
async function closePopup(p) { await send("Target.closeTarget", { targetId: p.id }).catch(() => {}); await sleep(200); }

// Waits for the popup the service worker opens on its own (WebAuthn).
async function awaitPopup() {
  const t = await waitTarget((t) => t.url.endsWith("/popup.html"), 15000).catch(async (e) => {
    const st = await evaluate(sw, "chrome.storage.session.get(null).then((x) => JSON.stringify(Object.keys(x)))").catch((e) => e.message);
    const res = await evaluate(tabSession, "JSON.stringify(window.__res)").catch((e) => e.message);
    throw new Error("no popup (session keys " + st + ", page result " + res + ")");
  });
  const s = await attach(t.targetId);
  await waitFor(s, "document.querySelector('[data-bw-hydrated]') && !document.body.innerText.includes('Loading')");
  await evaluate(s, H);
  lastPopup = s;
  return { s, id: t.targetId };
}

const PAGE_PK = `
  window.__b64 = (b) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/, '');
  window.__run = (p) => { window.__res = null; p.then((c) => { window.__res = { ok: true, c }; }, (e) => { window.__res = { ok: false, err: e.name + ': ' + e.message }; }); return true; };
  window.__derToRaw = (der) => { const d = new Uint8Array(der); let i = 2; const out = new Uint8Array(64);
    for (let k = 0; k < 2; k++) { i++; let len = d[i++]; let v = d.slice(i, i + len); i += len; while (v.length > 32 && v[0] === 0) v = v.slice(1); out.set(v, k * 32 + 32 - v.length); } return out; };
  true`;

async function passkeys() {
  await send("Target.closeTarget", { targetId: tabTarget });
  await openTab(site + "/login");
  await evaluate(tabSession, PAGE_PK);
  if (await evaluate(tabSession, "navigator.credentials.create.toString().includes('[native code]')")) throw new Error("the page hook is not installed");
  // Create: the service worker opens the popup, the user confirms there.
  await evaluate(tabSession, "__run(navigator.credentials.create({ publicKey: { rp: { id: 'localhost', name: 'Local' }, user: { id: new Uint8Array([1, 2, 3]), name: 'alice', displayName: 'Alice' }, challenge: new Uint8Array(32).fill(7), pubKeyCredParams: [{ type: 'public-key', alg: -7 }] } }))");
  let p = await awaitPopup();
  await waitFor(p.s, "__text().includes('Create a passkey for alice on localhost?')");
  await evaluate(p.s, "__click('Create passkey')");
  const made = await waitFor(tabSession, "window.__res && (window.__res.ok ? { id: __res.c.id, type: __res.c.type, alg: __res.c.response.getPublicKeyAlgorithm(), att: __res.c.authenticatorAttachment, cd: new TextDecoder().decode(__res.c.response.clientDataJSON), pub: __b64(__res.c.response.getPublicKey()), isPkc: __res.c instanceof PublicKeyCredential } : __res)");
  if (!made.id || made.type !== "public-key" || made.alg !== -7 || !made.isPkc) throw new Error("bad created credential " + JSON.stringify(made));
  const cd = JSON.parse(made.cd);
  if (cd.type !== "webauthn.create" || cd.origin !== site) throw new Error("bad create client data " + made.cd);
  ok("create a passkey (page hook -> popup -> vault)");
  await sleep(800);
  await closePopup(p);

  // Get: signs with the stored key; the page verifies the ES256 signature with WebCrypto.
  await evaluate(tabSession, `window.__pkid = ${JSON.stringify(made.id)}, window.__pub = ${JSON.stringify(made.pub)}, true`);
  await evaluate(tabSession, "__run(navigator.credentials.get({ publicKey: { rpId: 'localhost', challenge: new Uint8Array([9, 9, 9]), allowCredentials: [{ type: 'public-key', id: Uint8Array.from(atob(__pkid.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - __pkid.length % 4) % 4)), (ch) => ch.charCodeAt(0)) }] } }))");
  p = await awaitPopup();
  await waitFor(p.s, "__text().includes('Sign in to localhost with a passkey') && __text().includes('alice')");
  await evaluate(p.s, "__click('Sign in')");
  await waitFor(tabSession, "!!window.__res");
  const verified = await evaluate(tabSession, `(async () => {
    if (!__res.ok) return __res.err;
    const r = __res.c.response;
    const cd = JSON.parse(new TextDecoder().decode(r.clientDataJSON));
    if (cd.type !== 'webauthn.get' || cd.origin !== location.origin || cd.challenge !== 'CQkJ') return 'bad client data ' + JSON.stringify(cd);
    if (__res.c.id !== __pkid || __b64(r.userHandle) !== 'AQID') return 'bad id or user handle';
    const raw = Uint8Array.from(atob(__pub.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - __pub.length % 4) % 4)), (ch) => ch.charCodeAt(0));
    const key = await crypto.subtle.importKey('spki', raw, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
    const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', r.clientDataJSON));
    const auth = new Uint8Array(r.authenticatorData);
    const msg = new Uint8Array(auth.length + 32); msg.set(auth); msg.set(hash, auth.length);
    const good = await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, __derToRaw(r.signature), msg);
    return good ? 'verified' : 'bad signature';
  })()`);
  if (verified !== "verified") throw new Error("passkey sign-in: " + verified);
  ok("sign in with the passkey (signature verifies)");
  await sleep(800);
  await closePopup(p);

  // Fallback: "Use another device" hands the call to the browser's own WebAuthn (a virtual authenticator here).
  await send("WebAuthn.enable", {}, tabSession);
  await send("WebAuthn.addVirtualAuthenticator", { options: { protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true } }, tabSession);
  await evaluate(tabSession, "__run(navigator.credentials.create({ publicKey: { rp: { id: 'localhost', name: 'Local' }, user: { id: new Uint8Array([4, 5, 6]), name: 'bob', displayName: 'Bob' }, challenge: new Uint8Array(32).fill(1), pubKeyCredParams: [{ type: 'public-key', alg: -7 }] } }))");
  p = await awaitPopup();
  await waitFor(p.s, "__text().includes('Create a passkey for bob on localhost?')");
  await evaluate(p.s, "__click('Use another device')");
  const native = await waitFor(tabSession, "window.__res && (window.__res.ok ? { id: __res.c.id } : __res)", 20000);
  if (!native.id || native.id === made.id) throw new Error("fallback did not reach the browser's WebAuthn: " + JSON.stringify(native));
  ok("passkey fallback to the browser's WebAuthn");
  await sleep(800);
  await closePopup(p);
}

const ROOT = resolve(new URL("../../", import.meta.url).pathname);
const CLI = process.env.DEADBOLT_CLI || join(ROOT, ".build/deadbolt");
const RELAY = process.env.DEADBOLT_RELAY || "wss://p2p.dev.anoma.ly/ws";
const procs = [];

async function pairAndSync() {
  const dir = mkdtempSync(join(tmpdir(), "deadbolt-e2e-cli-"));
  const env = { ...process.env, DEADBOLT_VAULT: join(dir, "vault"), DEADBOLT_KDF: "fast", DEADBOLT_PASSWORD: "cli pw", DEADBOLT_RELAY: RELAY, HOME: dir };
  const run = (args) => new Promise((res, rej) => {
    const c = spawn(CLI, args, { env });
    let out = "";
    c.stdout.on("data", (b) => (out += b));
    c.stderr.on("data", (b) => (out += b));
    c.on("close", (code) => (code === 0 ? res(out) : rej(new Error("deadbolt " + args.join(" ") + " -> " + code + "\n" + out))));
  });
  const bg = (args) => {
    const c = spawn(CLI, args, { env });
    c.out = "";
    c.stdout.on("data", (b) => (c.out += b));
    c.stderr.on("data", (b) => (c.out += b));
    procs.push(c);
    return c;
  };
  try {
    const init = await run(["init", "--password", "cli pw"]);
    env.DEADBOLT_SECRET_KEY = init.match(/secret_key[^0-9a-f]*([0-9a-f]{64})/)[1];
    await run(["add", "--title", "From CLI", "--username", "cli-user", "--password", "cli-secret", "--url", "https://cli.example"]);

    // Erase this browser's vault, then join the CLI's.
    await evaluate(sw, `chrome.storage.local.set({ relay: ${JSON.stringify(RELAY)} }).then(() => true)`);
    let p = await openPopup();
    await evaluate(p.s, "__click('Settings')");
    await evaluate(p.s, "__click('Reset')");
    await evaluate(p.s, "__click(\"Erase this browser's vault\")");
    await waitFor(p.s, "__text().includes('Join a vault you already have')");
    await closePopup(p);
    ok("reset the local vault");

    const host = bg(["pair", "host", "--relay", RELAY, "--yes"]);
    const end = Date.now() + 60000;
    let code;
    while (!(code = host.out.match(/\b([a-z]+[- ][a-z]+[- ][a-z]+[- ][a-z]+)\b/)?.[1])) {
      if (Date.now() > end || host.exitCode !== null) throw new Error("no pairing code from the CLI:\n" + host.out);
      await sleep(200);
    }
    p = await openPopup();
    await evaluate(p.s, `__t('pair-code', ${JSON.stringify(code)}), __t('pair-password', 'browser pw'), __click('Pair')`);
    await waitFor(p.s, "__text().includes('Save your recovery kit') || __text().includes('Pairing failed')", 120000)
      .catch((e) => { throw new Error(e.message + "\nCLI pair host:\n" + host.out); });
    if (await evaluate(p.s, "__text().includes('Pairing failed')")) throw new Error("pairing failed: " + await evaluate(p.s, "document.getElementById('pair-status')?.textContent"));
    await evaluate(p.s, "__click('I saved it')");
    await waitFor(p.s, "__text().includes('+ New')");
    ok("join a CLI vault with its four-word code (blood-p2p)");
    for (let i = 0; i < 100 && host.exitCode === null; i++) await sleep(200);

    // The CLI listens; the browser pulls its item, then pushes one of its own.
    const listen = bg(["listen", "--relay", RELAY, ...(process.env.E2E_CLI_RELAY_ONLY ? ["--relay-only"] : [])]);
    await sleep(2500);
    const syncNow = async () => {
      await evaluate(p.s, "__click('Devices')");
      await waitFor(p.s, "!!document.getElementById('sync-status')");
      await waitFor(p.s, "!__text().includes('Syncing…')", 120000);
      await evaluate(p.s, "__click('Sync now')");
      await waitFor(p.s, "['Up to date'].includes(document.getElementById('sync-status')?.textContent) || /failed/.test(document.getElementById('sync-status')?.textContent)", 120000);
      const status = await evaluate(p.s, "document.getElementById('sync-status').textContent");
      const detail = await evaluate(p.s, "document.getElementById('sync-status').title");
      if (status !== "Up to date") throw new Error("sync: " + status + " (" + detail + ")\nCLI listen:\n" + listen.out);
      // Path telemetry: messages over the direct DataChannel, and the path both ends report.
      const direct = Number(detail.match(/direct (\d+);/)?.[1] ?? -1);
      const path = detail.split(";")[0];
      if (UDP_BLOCKED) {
        if (direct !== 0 || !/relay/.test(path)) throw new Error("expected a relay fallback with UDP blocked: " + detail + "\nCLI listen:\n" + listen.out);
      } else if (!(direct > 0) || !/direct-(lan|v4|v6)/.test(path) || !/direct-(lan|v4|v6)[^\n]*\(webrtc\)/.test(listen.out)) {
        throw new Error("expected a direct WebRTC path: " + detail + "\nCLI listen:\n" + listen.out);
      }
      console.log("   path: " + path + ", " + direct + " messages direct");
      await evaluate(p.s, "__click('Items')");
    };
    await syncNow();
    await waitFor(p.s, "__text().includes('From CLI')", 10000);
    ok("sync pulls the CLI's items" + (UDP_BLOCKED ? " (UDP blocked: relay fallback)" : " (direct WebRTC DataChannel)"));
    await evaluate(p.s, "__click('+ New')");
    await waitFor(p.s, "!!document.querySelector('[name=item-title]')");
    await evaluate(p.s, "__t('item-title', 'From Browser'), __t('item-username', 'web-user'), __t('item-password', 'web-secret'), __click('Save item')");
    await waitFor(p.s, "__text().includes('From Browser')");
    await syncNow();
    listen.kill("SIGINT");
    await sleep(500);
    const list = await run(["list"]);
    if (!list.includes("From Browser")) throw new Error("the CLI did not get the browser's item:\n" + list);
    ok("sync pushes the browser's items to the CLI" + (UDP_BLOCKED ? " (relay)" : " (direct)"));
    await closePopup(p);

    // The joined vault persists: reopening resumes it.
    p = await openPopup();
    await waitFor(p.s, "__text().includes('From CLI') && __text().includes('From Browser')");
    ok("joined vault persists across popups");
  } finally {
    for (const c of procs) if (c.exitCode === null) c.kill("SIGKILL");
    rmSync(dir, { recursive: true, force: true });
  }
}

const steps = [];
function ok(name) { steps.push(name); console.log("ok -", name); }

try {
  await connect();
  const swT = await waitTarget((t) => t.type === "service_worker" && t.url.endsWith("/blood-mv3-sw.js"));
  sw = await attach(swT.targetId);
  await openTab(site + "/login");
  if (process.env.E2E_ONLY_SYNC) {
    if (!existsSync(CLI)) throw new Error("no CLI at " + CLI);
    let p = await openPopup();
    await waitFor(p.s, "__text().includes('Create a vault')");
    await evaluate(p.s, "__t('create-password', 'correct horse battery'), __click('Create vault')");
    await waitFor(p.s, "__text().includes('Save your recovery kit')", 60000);
    await evaluate(p.s, "__click('I saved it')");
    await closePopup(p);
    await pairAndSync();
  } else {
  // Create a vault.
  let p = await openPopup();
  await waitFor(p.s, "__text().includes('Create a vault')");
  await evaluate(p.s, "__t('create-password', 'correct horse battery'), __click('Create vault')");
  await waitFor(p.s, "__text().includes('Save your recovery kit')", 60000);
  const secret = await evaluate(p.s, "document.getElementById('kit-secret').textContent");
  if (!/^[0-9a-f]{64}$/.test(secret)) throw new Error("bad secret key " + secret);
  await evaluate(p.s, "__click('I saved it')");
  await waitFor(p.s, "__text().includes('No items yet')");
  ok("create vault + recovery kit");

  // Add an item; title and URL default from the active tab.
  await evaluate(p.s, "__click('+ New')");
  await waitFor(p.s, "document.querySelector('[name=item-title]')?.value === 'localhost'");
  await evaluate(p.s, "__t('item-username', 'alice'), __t('item-password', 'hunter2-old'), __t('item-notes', 'otpauth://totp/Test:alice?secret=JBSWY3DPEHPK3PXP&issuer=Test'), __click('Save item')");
  await waitFor(p.s, "__text().includes('Suggested for this site') && __text().includes('alice')");
  ok("add item (suggested for the active site)");

  // Detail with TOTP, then edit the title.
  await evaluate(p.s, "document.querySelector('.item-main').click()");
  await waitFor(p.s, "/^\\d{3} \\d{3}$/.test(document.getElementById('detail-totp')?.textContent || '')");
  ok("detail shows a TOTP code");
  await evaluate(p.s, "__click('Edit')");
  await waitFor(p.s, "!!document.querySelector('[name=item-title]')");
  await evaluate(p.s, "__t('item-title', 'Local test'), __click('Save item')");
  await waitFor(p.s, "document.getElementById('detail-title')?.textContent === 'Local test'");
  ok("edit item");
  await closePopup(p);

  // Fill the login page from the popup.
  p = await openPopup();
  await waitFor(p.s, "__text().includes('Local test')");
  await evaluate(p.s, "__click('Fill')");
  await waitFor(tabSession, "document.getElementById('user').value === 'alice' && document.getElementById('pass').value === 'hunter2-old'");
  const searchUntouched = await evaluate(tabSession, "document.getElementById('search').value === ''");
  if (!searchUntouched) throw new Error("filled the search box");
  ok("fill login form in the top frame");
  await closePopup(p);

  // Submit with a changed password -> update offer.
  await evaluate(tabSession, "document.getElementById('pass').value = 'hunter2-new', document.getElementById('go').click(), true");
  await waitFor(tabSession, "location.pathname === '/done' && document.readyState === 'complete'");
  p = await openPopup();
  await waitFor(p.s, "__text().includes('Update the password of Local test')");
  await evaluate(p.s, "__click('Update')");
  await waitFor(p.s, "__text().includes('Password updated') && !__text().includes('Update the password')");
  await evaluate(p.s, "document.querySelector('.item-main').click()");
  await waitFor(p.s, "!!document.getElementById('detail-password')");
  await evaluate(p.s, "__click('Show')");
  await waitFor(p.s, "document.getElementById('detail-password').textContent === 'hunter2-new'");
  ok("update-login offer after submit");
  await closePopup(p);

  // A login on another site -> save offer.
  await send("Target.closeTarget", { targetId: tabTarget });
  await openTab(otherSite + "/login");
  await evaluate(tabSession, "document.getElementById('user').value = 'bob', document.getElementById('pass').value = 's3cret-bob', document.getElementById('f').requestSubmit(), true");
  await waitFor(tabSession, "location.pathname === '/done' && document.readyState === 'complete'");
  p = await openPopup();
  await waitFor(p.s, "__text().includes('Save this login for bob on 127.0.0.1?')");
  await evaluate(p.s, "__click('Save')");
  await waitFor(p.s, "__text().includes('Login saved') && __text().includes('bob')");
  ok("save-login offer after submit");

  // Lock, then unlock with the password (secret key remembered on this device).
  await evaluate(p.s, "__click('Lock')");
  await waitFor(p.s, "__text().includes('Unlock')");
  await evaluate(p.s, "__t('unlock-password', 'correct horse battery'), document.querySelector('form').requestSubmit(), true");
  await waitFor(p.s, "__text().includes('bob') && __text().includes('Local test')", 60000);
  ok("lock and unlock");
  await closePopup(p);

  // Reopening the popup keeps the session.
  p = await openPopup();
  await waitFor(p.s, "__text().includes('Local test')");
  ok("session survives popup close");
  await closePopup(p);

  await passkeys();
  if (!process.env.E2E_NO_NET && existsSync(CLI)) await pairAndSync();
  else console.log("skip - pairing and sync (no CLI at " + CLI + " or E2E_NO_NET)");
  }
  console.log("\nall " + steps.length + " checks passed");
} catch (err) {
  console.error("FAILED after:", steps.join(", ") || "(nothing)");
  console.error(err);
  if (lastPopup) console.error("popup text:\n" + (await evaluate(lastPopup, "document.body.innerText").catch((e) => e.message)));
  process.exitCode = 1;
} finally {
  try { ws?.close(); } catch {}
  proc.kill();
  server.stop(true);
  await sleep(300);
  rmSync(profile, { recursive: true, force: true });
}
