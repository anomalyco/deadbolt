// End-to-end check of the unpacked extension in headless Chromium over raw CDP (no npm).
// Usage: bun extension/e2e/e2e.mjs [dist]   (CHROME_BIN: a Chromium that still honors --load-extension)
// Creates a vault, adds/edits an item, fills a login page, and saves/updates logins from submits.
import { mkdtempSync, readFileSync, rmSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

const dist = resolve(process.argv[2] || "extension/dist");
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

const steps = [];
function ok(name) { steps.push(name); console.log("ok -", name); }

try {
  await connect();
  const swT = await waitTarget((t) => t.type === "service_worker" && t.url.endsWith("/blood-mv3-sw.js"));
  sw = await attach(swT.targetId);
  await openTab(site + "/login");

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
