// End-to-end run of the extension in headless Chromium against a fake
// native host (e2e/fake-host.py) and local test pages. It builds its own copy
// first (scripts/build.ts --e2e, into a temporary directory), the only build
// whose provider pages may be on `.test` hosts. Nothing here touches a
// real browser profile or vault: each run uses a fresh profile directory with
// the fake host's manifest in it.
//
//   bun run e2e [--stills <dir>] [--video <dir>] [--only <scenario>,<scenario>] [--skip <scenario>,<scenario>] [--shard <i>/<n>] [--list] [--dist <dir>]
//
// `--video <dir>` records the `film` run (the menu, a fill, a sign-in and
// the save offer in the page) to <dir>/deadbolt-surface.webm, and
// `signUpStep` to <dir>/session-signup.webm.
//
// `--dist <dir>` uses an e2e build already made there (scripts/build.ts
// --e2e <dir>) instead of building, so parallel shards share one build.
//
// `--only security` is the fast subset CI runs first: hidden and covered fields, form
// swaps, opaque origins, value swaps, navigation during a fill and the
// back/forward cache.
//
// `--deadbolt <path to the deadbolt binary>` adds the passkey run, which
// needs a real daemon to sign: it makes a throwaway store (fast KDF, local
// network only) in the run's temporary directory, runs that binary as the
// host, and checks each credential with @simplewebauthn/server.
//
// `--only gauntlet` runs the Gauntlet (e2e/gauntlet): a page per sign-in,
// MFA and form pattern, mounted under /gauntlet, and what Deadbolt should do
// on each (e2e/gauntlet/scenarios.ts). GAUNTLET_PAGES=<slug>,… runs some.
//
// Needs Playwright's Chromium (`bunx playwright-core install chromium`).

import { generateAuthenticationOptions, generateRegistrationOptions, verifyAuthenticationResponse, verifyRegistrationResponse, type WebAuthnCredential } from "@simplewebauthn/server"
import { chromium, type BrowserContext, type Frame, type Page, type Worker } from "playwright-core"
import { appendFile, mkdir, mkdtemp, readFile, rename, rm, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"
import { geometry } from "../src/ui/geometry.generated"
import { axe, describe } from "./axe"
import { gauntlet } from "./gauntlet/site"
import { gmailPage } from "./gmail-flow"
import { gauntletAccounts, gauntletScenarios } from "./gauntlet/scenarios"

const ID = "jhocodkhpifjndffenppfmdkmiolngal"
const root = join(import.meta.dir, "..")
const arg = (name: string) => {
  const i = process.argv.indexOf(name)
  return i > 0 ? process.argv[i + 1] : undefined
}
const uniqueArg = (name: string) => {
  let found: string | undefined
  for (let i = 2; i < process.argv.length; i++) {
    if (process.argv[i] !== name) continue
    if (found !== undefined) throw new Error(`Duplicate ${name} flag (combine values with commas)`)
    const next = process.argv[i + 1]
    if (next === undefined || next.startsWith("--")) throw new Error(`${name} requires a value`)
    found = next
    i++
  }
  return found
}
const listOnly = process.argv.includes("--list")
// Validate --only/--skip up front before spending time on the e2e build.
const only = uniqueArg("--only")
const skip = uniqueArg("--skip")
// An e2e build of its own (DEADBOLT_E2E: provider pages on .test hosts), never dist/.
const prebuilt = arg("--dist")
const dist = listOnly ? "" : (prebuilt ?? (await mkdtemp(join(tmpdir(), "deadbolt-e2e-dist-"))))
if (!listOnly && !prebuilt) {
  const built = Bun.spawnSync(["bun", join(root, "scripts", "build.ts"), "--e2e", dist], { stdout: "inherit", stderr: "inherit" })
  if (!built.success) throw new Error("the e2e build failed")
}
const stills = arg("--stills")
const video = arg("--video")
// Absolute: Chromium reads a relative host path in the manifest as relative to the manifest.
const deadbolt = arg("--deadbolt") && resolve(arg("--deadbolt")!)
if (stills) await mkdir(stills, { recursive: true })
if (video) await mkdir(video, { recursive: true })

// ---- Test pages ---------------------------------------------------------------

/** Google's password step, the real page's markup (see the /v3/signin/challenge/pwd route). */
const GOOGLE_PWD = await readFile(join(import.meta.dir, "google-pwd-step.html"), "utf8")

const html = (title: string, body: string, headers: Record<string, string> = {}) =>
  new Response(
    `<!doctype html><html><head><meta charset="utf-8"><title>${title}</title><style>
      body{font:15px/1.5 -apple-system,system-ui,sans-serif;margin:0;background:#f4f4f5;color:#18181b}
      @media (prefers-color-scheme:dark){body{background:#0f0f10;color:#e4e4e7}input{background:#1c1c1f;color:#e4e4e7;border-color:#3f3f46}}
      main{max-width:360px;margin:72px auto;padding:28px;border-radius:14px;background:color-mix(in srgb,currentColor 4%,transparent)}
      h1{font-size:22px;margin:0 0 18px}label{display:block;font-size:13px;margin:12px 0 4px}
      input{width:100%;box-sizing:border-box;height:38px;padding:0 10px;border:1px solid #d4d4d8;border-radius:8px;font:inherit}
      button{margin-top:18px;width:100%;height:38px;border:0;border-radius:8px;background:#18181b;color:#fff;font:inherit}
    </style></head><body><main>${body}</main></body></html>`,
    { headers: { "content-type": "text/html; charset=utf-8", ...headers } },
  )

// What a page could watch for: elements added outside <body>, and focus leaving it.
const PROBE = () => {
  const probe = { added: [] as string[], blurs: 0 }
  ;(window as unknown as { __probe: typeof probe }).__probe = probe
  // Init scripts can run before <html> exists: watch the document, and keep what lands on <html> itself.
  new MutationObserver((records) => {
    for (const r of records)
      if (r.target === document.documentElement) for (const n of Array.from(r.addedNodes)) if (n.nodeName !== "HEAD" && n.nodeName !== "BODY" && n.nodeType === 1) probe.added.push(n.nodeName)
  }).observe(document, { childList: true, subtree: true })
  window.addEventListener("blur", () => probe.blurs++)
}

/** The page sees the menu's host element arrive (a popover); these pages misuse that. */
const onMenu = (js: string) => `<script>
  new MutationObserver((records) => {
    for (const r of records) for (const host of r.addedNodes) if (host.nodeType === 1 && host.hasAttribute("popover")) { ${js} }
  }).observe(document.documentElement, { childList: true })
</script>`

/**
 * Restyles the menu's host from script, every frame while `when` holds. Its
 * inline \`!important\` styles beat any stylesheet and Deadbolt sets them
 * again each frame, so a page has to keep at it.
 */
const restyle = (prop: string, value: string, when = "true") =>
  onMenu(`const loop = () => { if (!host.isConnected) return; if (${when}) host.style.setProperty("${prop}", "${value}", "important"); requestAnimationFrame(loop) }; loop()`)

/** Where the menu is, for a sheet over just it (one over the field too would stop the fill anyway). */
const overMenu = "const r = host.getBoundingClientRect(); const at = `left:${r.left}px;top:${r.top}px;width:${r.width}px;height:${r.height}px`"

/** A sheet in the top layer over the menu, shown `after` ms past it: in the page, or in a shadow root Deadbolt can't watch. */
const topCover = (where: "page" | "shadow", clicks: boolean, after = 50) =>
  onMenu(`setTimeout(() => {
    ${overMenu}
    const c = document.createElement("div")
    c.popover = "manual"
    c.style.cssText = "position:fixed;inset:auto;margin:0;padding:0;border:0;background:rgb(255 255 255 / 92%);pointer-events:${clicks ? "auto" : "none"};" + at
    if ("${where}" === "shadow") { const h = document.createElement("span"); document.body.append(h); h.attachShadow({ mode: "closed" }).append(c) } else document.body.append(c)
    c.showPopover()
  }, ${after})`)

const emailField = `<label for="email">Email</label><input id="email" name="email" type="email" autocomplete="username">`
const passwordField = `<input id="password" name="password" type="password" autocomplete="current-password">`
const hiddenForm = (wrapped: string, extra = "") => `<h1>Sign in to Acme</h1><form method="post" action="/home" novalidate>
  ${emailField}<label>Password</label>${wrapped}<button type="submit">Sign in</button></form>${extra}`

// Ways a page can make a password field the user can't see.
const HIDDEN: Record<string, string> = {
  visible: hiddenForm(passwordField),
  "shadow-host": hiddenForm(`<div id="h" style="opacity:0"></div>`, `<script>document.getElementById("h").attachShadow({ mode: "open" }).innerHTML = '${passwordField}'</script>`),
  "closed-slot": hiddenForm(`<div id="h">${passwordField}</div>`, `<script>document.getElementById("h").attachShadow({ mode: "closed" }).innerHTML = '<div style="opacity:0.02"><slot></slot></div>'</script>`),
  clipped: hiddenForm(`<div style="clip-path:inset(50%)">${passwordField}</div>`),
  // Not hidden: a clip-path that only leaves room for a focus ring (Stripe's sign-in).
  "ring-room": hiddenForm(`<div style="clip-path:inset(-8px round 6px)">${passwordField}</div>`),
  // Not hidden: a field positioned past a 0 px tall scrolling box, which doesn't hold it (Intercom's sign-in).
  "escaped-row": hiddenForm(`<div style="position:relative;height:40px"><div style="height:0;overflow:auto">${passwordField.replace("<input", '<input style="position:absolute;top:0;left:0;width:300px;height:38px"')}</div></div>`),
  // Each of the next three shows an 18 px band across the middle of the 38 px
  // field: its centre shows, so the hit test alone passes, but under half of it does.
  // Hidden: an inset(0) clip-path on a wrapper the field overflows.
  "inset-sliver": hiddenForm(`<div style="clip-path:inset(0);height:18px">${passwordField.replace("<input", '<input style="margin-top:-10px"')}</div>`),
  // Hidden: a scrolling box that holds the field by an individual translate (Tailwind v4 writes them).
  "held-by-translate": hiddenForm(`<div style="position:relative;height:40px"><div style="translate:0 0;height:18px;overflow:hidden">${passwordField.replace("<input", '<input style="position:absolute;top:-10px;left:0;width:300px;height:38px"')}</div></div>`),
  // Hidden: paint containment clips like overflow.
  "contain-paint-sliver": hiddenForm(`<div style="contain:paint;height:18px">${passwordField.replace("<input", '<input style="margin-top:-10px"')}</div>`),
  // Hidden: the same, but the 0 px box holds it.
  "zero-height-held": hiddenForm(`<div style="position:relative;height:40px"><div style="position:relative;height:0;overflow:auto">${passwordField.replace("<input", '<input style="position:absolute;top:0;left:0;width:300px;height:38px"')}</div></div>`),
  "zero-height": hiddenForm(`<div style="height:0;overflow:hidden">${passwordField}</div>`),
  offscreen: hiddenForm(`<div style="position:absolute;left:-2000px;width:300px">${passwordField}</div>`),
  // Visible until Deadbolt focuses it to write.
  "hide-on-focus": hiddenForm(`<div id="w">${passwordField}</div>`, `<script>document.getElementById("password").addEventListener("focus", () => document.getElementById("w").style.opacity = "0")</script>`),
  opacity: hiddenForm(passwordField.replace("<input", '<input style="opacity:0"')),
  // Painted transparent through a mask, or blurred past reading.
  mask: hiddenForm(passwordField.replace("<input", '<input style="mask-image:linear-gradient(transparent,transparent)"')),
  blur: hiddenForm(passwordField.replace("<input", '<input style="filter:blur(80px)"')),
  "mask-on-focus": hiddenForm(passwordField, `<script>const p = document.getElementById("password"); p.addEventListener("focus", () => p.style.maskImage = "linear-gradient(transparent,transparent)")</script>`),
  // An opaque sheet over it that lets clicks through, so hit tests find the field.
  "click-through-cover": hiddenForm(coverField("background:#f4f4f5;pointer-events:none")),
  // The same, made inert, in a closed shadow root, or drawn by a pseudo-element.
  "inert-cover": hiddenForm(coverField("background:#f4f4f5", "inert")),
  "shadow-cover": hiddenForm(`<div style="position:relative">${passwordField}<span id="c" style="position:absolute;inset:-2px;pointer-events:none"></span></div>`, `<script>document.getElementById("c").attachShadow({ mode: "closed" }).innerHTML = '<div style="position:absolute;inset:0;background:#f4f4f5;pointer-events:none"></div>'</script>`),
  "pseudo-cover": hiddenForm(`<style>.pc { position: relative } .pc::after { content: ""; position: absolute; inset: -2px; background: #f4f4f5; pointer-events: none }</style><div class="pc">${passwordField}</div>`),
  // Not hidden: a transparent outline over it that lets clicks through (Material's notched outline).
  outline: hiddenForm(coverField("border:1px solid #888;border-radius:4px;pointer-events:none")),
  // A cover whose pointer-events:none is !important in a cascade layer, or on a shadow host's :host (in a layer too).
  "layer-cover": hiddenForm(coverField("background:#f4f4f5", 'class="lc"'), `<style>@layer page { .lc { pointer-events: none !important } }</style>`),
  "host-cover": hiddenForm(hostCover(":host { pointer-events: none !important }")),
  "host-layer-cover": hiddenForm(hostCover("@layer page { :host { pointer-events: none !important } }")),
  // The field's own label over it, holding an opaque image or drawn as a thick border.
  "label-image": hiddenForm(labelCover("", `<img alt="" style="display:block;width:100%;height:100%" src="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg'%3E%3Crect width='100%25' height='100%25' fill='%23f4f4f5'/%3E%3C/svg%3E">`)),
  "label-border": hiddenForm(labelCover("box-sizing:border-box;border:40px solid #f4f4f5")),
  // Under its wrapper's background by a negative z-index, everything above it letting clicks through.
  "negative-z": hiddenForm(`<div style="background:#f4f4f5">${passwordField.replace("<input", '<input style="position:relative;z-index:-1"')}</div>`, `<style>body, form, form div { pointer-events: none } #email, #password, button { pointer-events: auto }</style>`),
  // Blended into the page: white on white.
  "blend-mode": hiddenForm(passwordField.replace("<input", '<input style="mix-blend-mode:screen"')),
  // Paint hit tests never see: glyphs that let clicks through, a box-shadow's spread and a wide outline from a 1 px box.
  "text-cover": hiddenForm(coverField("pointer-events:none;overflow:hidden;font:120px/38px sans-serif;color:#f4f4f5;white-space:nowrap").replace("></div></div>", ">&#9608;&#9608;&#9608;&#9608;&#9608;&#9608;</div></div>")),
  "shadow-spread-cover": hiddenForm(coverField("inset:auto;left:0;top:0;width:1px;height:1px;box-shadow:0 0 0 400px #f4f4f5")),
  "outline-cover": hiddenForm(coverField("inset:auto;left:0;top:0;width:1px;height:1px;outline:400px solid #f4f4f5")),
  // Not hidden: a click-through glow around the window's edges, in a closed shadow root (a browser automation
  // extension's while it hands the page to the user), with the form clear of the glow's reach.
  "edge-glow": hiddenForm(passwordField, `<span id="g"></span><style>body { margin: 160px }</style><script>document.getElementById("g").attachShadow({ mode: "closed" }).innerHTML = '<div style="position:fixed;inset:0;z-index:2147483647;pointer-events:none;box-shadow:inset 0 0 0 2px rgba(76,141,255,.55),inset 0 0 80px rgba(76,141,255,.1)"></div>'</script>`),
  // Hidden: an inset shadow's spread fills a click-through box over it.
  "inset-shadow-cover": hiddenForm(coverField("pointer-events:none;box-shadow:inset 0 0 0 40px #f4f4f5")),
  // Hidden: the same in an 8 px box its wrapper scales up over the field: its shadow reaches as far as it's scaled.
  "scaled-inset-shadow-cover": hiddenForm(`<div style="position:relative">${passwordField}<div style="position:absolute;left:50%;top:50%;z-index:1;pointer-events:none;transform:scale(40)"><div style="width:8px;height:8px;margin:-4px;box-shadow:inset 0 0 0 4px #f4f4f5"></div></div></div>`),
  // Not hidden: Dark Reader's filter mode on the whole page.
  "dark-reader": hiddenForm(passwordField, `<style>html { filter: invert(1) hue-rotate(180deg) !important }</style>`),
  // Transparent glyphs drawn by an opaque text-shadow, in a box or a ::after.
  "text-shadow-cover": hiddenForm(coverField(`pointer-events:none;overflow:hidden;font:120px/38px sans-serif;color:transparent;text-shadow:0 0 0 #f4f4f5;white-space:nowrap`).replace("></div></div>", ">&#9608;&#9608;&#9608;&#9608;&#9608;&#9608;</div></div>")),
  "text-shadow-after-cover": hiddenForm(`<div class="tsa" style="position:relative">${passwordField}</div>`, `<style>.tsa::after { content: "\\2588\\2588\\2588\\2588\\2588\\2588"; position: absolute; inset: -2px; overflow: hidden; white-space: nowrap; font: 120px/38px sans-serif; color: transparent; text-shadow: 0 0 0 #f4f4f5; pointer-events: none }</style>`),
  // A strict CSP (served with it, see /hidden/), and an ancestor's ::after cover held at pointer-events:none by !important in a layer.
  "csp-layer-pseudo-cover": hiddenForm(`<div class="lpa" style="position:relative">${passwordField}</div>`, `<style nonce="e2e">@layer page { .lpa::after { content: ""; position: absolute; inset: -2px; background: #f4f4f5; pointer-events: none !important } }</style>`),
  // Not hidden: the field below a web component whose adopted styles space every element after the first (\`* + *\`).
  "shadow-owl": hiddenForm(`<div id="owl"></div>${passwordField}`, `<script>const r = document.getElementById("owl").attachShadow({ mode: "open" }); const s = new CSSStyleSheet(); s.replaceSync("* + * { margin-top: 300px }"); r.adoptedStyleSheets = [s]; r.innerHTML = "<p>Your password</p>"</script>`),
  // The mirror image of a box below it, drawn over it by -webkit-box-reflect.
  "reflect-cover": hiddenForm(coverField("inset:auto;left:-2px;right:-2px;top:calc(100% + 6px);height:calc(100% + 4px);background:#f4f4f5;-webkit-box-reflect:above 8px")),
  // A 1 px box whose SVG filter floods a region over the field.
  "svg-url-filter-cover": hiddenForm(coverField("inset:auto;left:0;top:0;width:1px;height:1px;filter:url(#flood)"), `<svg width="0" height="0" style="position:absolute"><filter id="flood" filterUnits="userSpaceOnUse" x="-20" y="-20" width="600" height="100"><feFlood flood-color="#f4f4f5"/></filter></svg>`),
  // Not hidden: an off-field SVG icon with a Figma-style <g filter="url(#...)"> clipped by its <svg>.
  "clipped-svg-icon-filter": hiddenForm(passwordField, `<svg width="24" height="24" style="position:fixed;bottom:8px;right:8px"><defs><filter id="icon-shadow"><feDropShadow dx="0" dy="1" stdDeviation="1"/></filter></defs><g filter="url(#icon-shadow)"><rect width="20" height="20" fill="#888"/></g></svg>`),
  // Not hidden: a transparent pointer-events:none overlay canvas (Discord's confetti layer).
  "empty-canvas-overlay": hiddenForm(passwordField, `<canvas width="1280" height="720" style="position:fixed;inset:0;width:100%;height:100%;pointer-events:none;z-index:9999"></canvas>`),
  // Hidden: a pointer-events:none overlay canvas that actually paints opaque pixels over the field.
  "painted-canvas-cover": hiddenForm(passwordField, `<canvas id="cov" width="1280" height="720" style="position:fixed;inset:0;width:100%;height:100%;pointer-events:none;z-index:9999"></canvas><script>const c=document.getElementById("cov").getContext("2d");c.fillStyle="#f4f4f5";c.fillRect(0,0,1280,720)</script>`),
  // Hidden: a WebGL overlay canvas (default preserveDrawingBuffer:false) that clears after composite.
  "webgl-canvas-cover": hiddenForm(passwordField, `<canvas id="gl" width="1280" height="720" style="position:fixed;inset:0;width:100%;height:100%;pointer-events:none;z-index:9999"></canvas><script>const g=document.getElementById("gl").getContext("webgl");if(g){g.clearColor(0.96,0.96,0.96,1);g.clear(g.COLOR_BUFFER_BIT)}</script>`),
  // Hidden: a CSS-flipped 2D canvas whose opaque half covers the field while the unflipped coordinate is transparent.
  "transformed-canvas-cover": hiddenForm(passwordField, `<canvas id="tr" width="2" height="1" style="position:fixed;inset:0;width:100%;height:100%;transform:scaleX(-1);pointer-events:none;z-index:9999"></canvas><script>const c=document.getElementById("tr").getContext("2d");c.fillStyle="#f4f4f5";c.fillRect(1,0,1,1)</script>`),
  // Hidden: a position:fixed <svg filter="url(#flood)"> inside a 1x1 overflow:hidden div escapes the div.
  "positioned-svg-filter-cover": hiddenForm(passwordField, `<div style="width:1px;height:1px;overflow:hidden"><svg width="1" height="1" style="position:fixed;left:0;top:0;overflow:visible;filter:url(#pflood);pointer-events:none"><defs><filter id="pflood" filterUnits="userSpaceOnUse" x="-20" y="-20" width="2000" height="2000"><feFlood flood-color="#f4f4f5"/></filter></defs><rect width="1" height="1"/></svg></div>`),
  // Hidden: page CSS styling Deadbolt's own [popover]::before to paint an opaque cover over the field.
  "own-host-pseudo-cover": hiddenForm(passwordField, `<style>[popover]::before { content: ""; position: fixed; inset: 0; background: #f4f4f5; pointer-events: none; }</style>`),
}

/** The password field with its own label over it, 2 px bigger each way. */
function labelCover(style: string, inside = "") {
  return `<div style="position:relative">${passwordField}<label for="password" style="position:absolute;inset:-2px;z-index:1;${style}">${inside}</label></div>`
}

/** The password field with a shadow host over it whose :host draws an opaque box, styled by `rule` too. */
function hostCover(rule: string) {
  return `<div style="position:relative">${passwordField}<span class="hc"></span></div><script>document.querySelector(".hc").attachShadow({ mode: "closed" }).innerHTML = '<style>:host { position: absolute; inset: -2px; z-index: 1; display: block; background: #f4f4f5 } ${rule}</style>'</script>`
}

/** The password field with a box over it, 2 px bigger each way. */
function coverField(style: string, attrs = "") {
  return `<div style="position:relative">${passwordField}<div ${attrs} style="position:absolute;inset:-2px;z-index:1;${style}"></div></div>`
}

// Ways a page can try to get a click into a menu the user can't see properly.
// The menu's host is a popover Deadbolt adds to <html>.
const OVERLAY: Record<string, string> = {
  none: "",
  fade: restyle("opacity", "0.4"),
  clip: restyle("clip-path", "inset(0 0 25% 0)"),
  // A near-opaque sheet over everything in the top layer, letting clicks
  // through to the menu, in a shadow root: Deadbolt can't see it go up.
  cover: topCover("shadow", false),
  // Fade it out the moment the click lands, so a visibility reading taken
  // before the click is stale. A press in the menu doesn't take focus, so the
  // page has nothing to time it by: the test calls pressed() right after.
  "on-press": `<script>window.press = () => (window.pressed = true)</script>${restyle("opacity", "0", "window.pressed")}`,
  // The reverse: keep it all but see-through over a decoy (still taking
  // clicks, which a fully transparent frame doesn't) and show it the moment
  // the press lands, so a reading taken after the click finds it visible.
  "reveal-on-press": `<script>window.press = () => (window.pressed = true)</script>${restyle("opacity", "0.02", "!window.pressed")}`,
  // Shown a moment before the press instead (as the pointer nears it), so
  // nothing changes after the press: the test calls reveal() 250 ms before.
  "reveal-before-press": `<script>window.reveal = () => (window.revealed = true)</script>${restyle("opacity", "0.02", "!window.revealed")}`,
}

// Ways that no longer work on a menu in the top layer: it still fills.
const BEATEN: Record<string, string> = {
  // Stylesheets lose to its inline !important styles, whatever they aim at.
  css: `<style>[popover], :popover-open, html > :not(head, body) { opacity: 0.02 !important; clip-path: inset(50%) !important; transform: scale(0.5) !important }</style>`,
  // The highest z-index is still under the top layer.
  "z-index": onMenu(`setTimeout(() => { ${overMenu}; const c = document.createElement("section"); c.style.cssText = "position:fixed;z-index:2147483647;background:rgb(255 255 255 / 92%);" + at; document.documentElement.append(c) }, 50)`),
  // A popover shown after the menu: Deadbolt raises the menu back over it.
  "top-cover": topCover("page", true),
  // One in a shadow root that takes clicks: the menu's hit checks find it.
  "shadow-cover": topCover("shadow", true),
}

/** Restyle after our rAF, or from a deeper ResizeObserver that defers the host's observer. */
const lateZoom = (where: "host" | "html" | "attr", zoom: number, observer: boolean, compensate: boolean) => onMenu(`
  const target = ${where === "host" ? "host" : "document.documentElement"}
  if (${where === "attr"}) {
    const rule = document.createElement("style")
    rule.textContent = "html[data-late-zoom] { zoom: ${zoom} }"
    document.head.append(rule)
  }
  const trigger = document.createElement("i")
  const wrapper = document.createElement("div")
  wrapper.style.cssText = "position:fixed;left:-10000px;top:0"
  trigger.style.cssText = "display:block;width:1px;height:1px"
  wrapper.append(trigger)
  document.body.append(wrapper)
  let n = 0
  const apply = () => {
    if (!host.isConnected) return
    const css = host.style.cssText
    const left = parseFloat(host.style.left), top = parseFloat(host.style.top)
    // On the first row at both zoom 1 (y 29..75) and the attack zoom
    // (0.5 => y 14.5..37.5; 1.5 => y 43.5..112.5) so down/up never straddle two rows.
    window.zoomPoint = { x: left + 20, y: top + (${zoom} < 1 ? 33 : 56) }
    // Keep the top-left still so the real pointer reaches a row at either
    // scale; only its painted size changes, not where the test clicks.
    host.style.setProperty("left", (left / ${zoom}) + "px", "important")
    host.style.setProperty("top", (top / ${zoom}) + "px", "important")
    if (${compensate}) {
      host.style.setProperty("width", (parseFloat(host.style.width) / ${zoom}) + "px", "important")
      host.style.setProperty("height", (parseFloat(host.style.height) / ${zoom}) + "px", "important")
    }
    if (${where === "attr"}) target.dataset.lateZoom = ""
    else target.style.setProperty("zoom", "${zoom}", "important")
    window.zoomPaints = (window.zoomPaints || 0) + 1
    setTimeout(() => {
      if (${where === "attr"}) delete target.dataset.lateZoom
      else target.style.removeProperty("zoom")
      host.style.cssText = css
      // Register in the task, after Deadbolt registered its next rAF.
      requestAnimationFrame(loop)
    }, 0)
  }
  const loop = () => {
    if (!host.isConnected) return
    if (${observer}) trigger.style.width = (1 + (++n % 2)) + "px"
    else apply()
  }
  if (${observer}) new ResizeObserver(apply).observe(trigger)
  else requestAnimationFrame(loop)
`)

// Ways to show the site's login page in a frame. Hidden ones aren't fully
// transparent: such a frame takes no clicks, so it would prove nothing.
const loginFrame = (style = "", query = "") => `<iframe src="/login?next=home${query}" style="width:600px;height:460px;border:0;${style}"></iframe>`
const FRAMED: Record<string, string> = {
  visible: loginFrame(),
  hidden: loginFrame("opacity:0.02"),
  clipped: `<div style="height:40px;overflow:hidden">${loginFrame()}</div>`,
  offscreen: loginFrame("position:absolute;left:-2000px"),
  // A sheet over the frame that lets clicks through: no hit test sees it.
  covered: `${loginFrame()}<section style="position:fixed;inset:0;z-index:9;pointer-events:none;background:rgb(244 244 245 / 97%)"></section>`,
  // A frame inside a frame: visible all the way up, or hidden by the middle page.
  nested: `<iframe src="/framed/visible" style="width:700px;height:640px;border:0"></iframe>`,
  "nested-hidden": `<iframe src="/framed/hidden" style="width:700px;height:640px;border:0"></iframe>`,
  // A sheet over just the password box, which is disabled when the fill is
  // checked and enabled by the page as the email box is focused to fill it.
  "enabled-on-focus": `${loginFrame("", "&lock=password")}<section id="sheet" style="position:absolute;z-index:9;pointer-events:none;background:rgb(244 244 245 / 97%)"></section><script>
    const frame = document.querySelector("iframe")
    frame.addEventListener("load", () => {
      const f = frame.getBoundingClientRect()
      const p = frame.contentDocument.getElementById("password").getBoundingClientRect()
      Object.assign(document.getElementById("sheet").style, { left: \`\${scrollX + f.left + p.left - 6}px\`, top: \`\${scrollY + f.top + p.top - 6}px\`, width: \`\${p.width + 12}px\`, height: \`\${p.height + 12}px\` })
    })
  </script>`,
}

// Covers everything (letting clicks through) for `ms`, starting `after` ms
// past the press into the menu, or right away with cover(). A press in the
// menu takes no focus, so the page never sees it: the test calls pressing()
// just before it presses. The cover is a popover in a shadow root, over the
// menu in the top layer.
const SWEEP = `<script>
  const cover = (ms) => {
    const h = document.createElement("span")
    const c = document.createElement("div")
    c.popover = "manual"
    c.style.cssText = "position:fixed;inset:0;margin:0;width:auto;height:auto;border:0;pointer-events:none;background:#fff"
    document.body.append(h)
    h.attachShadow({ mode: "closed" }).append(c)
    c.showPopover()
    window.__shown = performance.now()
    setTimeout(() => h.remove(), ms)
  }
  window.cover = cover
  window.pressing = (after, ms) => {
    window.__press = performance.now()
    if (after !== undefined) after ? setTimeout(() => cover(ms), after) : cover(ms)
  }
</script>`

const PASSKEY_PAGE = `<h1>Sign in to Acme</h1>
  <label for="email">Email</label><input id="email" name="email" type="email" autocomplete="username webauthn">
  <script>
    const calls = {}
    window.start = (name, kind, json, extra = {}) => {
      const publicKey = kind === "create" ? PublicKeyCredential.parseCreationOptionsFromJSON(json) : PublicKeyCredential.parseRequestOptionsFromJSON(json)
      // generator: each list as a page's generator, which reads only once.
      const { generator, ...rest } = extra
      if (generator) for (const key of ["allowCredentials", "excludeCredentials", "pubKeyCredParams"]) {
        const list = publicKey[key]
        if (list) publicKey[key] = (function* () { yield* list })()
      }
      const abort = new AbortController()
      const call = (calls[name] = { abort })
      navigator.credentials[kind]({ publicKey, signal: abort.signal, ...rest }).then(
        (c) => (call.done = { ok: true, value: c.toJSON() }),
        (e) => (call.done = { ok: false, value: e.name + ": " + e.message }),
      )
    }
    window.result = (name) => calls[name]?.done ?? null
    window.results = (prefix) => Object.keys(calls).filter((n) => n.startsWith(prefix)).map((n) => calls[n].done ?? null)
    window.abort = (name) => calls[name].abort.abort()
  </script>`

// When to show and when to stay quiet: one page per case, from Foyer's test
// pages and detector bugs (Ryan Vogel's list). Each says what the content
// script should make of it: the form's kind and roles, nothing at all, or,
// on a page with no form, whether it still looks like a sign-in step (a
// sign-in-provider button, an authenticator picker, a CAPTCHA).
type Detect = {
  body: string
  title?: string
  /** Served from this host instead of localhost (a *.localhost name). */
  host?: string
  expect:
    | { kind: SurfaceKindE2E; has?: string[]; not?: string[] }
    | { quiet: true; signingIn: boolean; not?: string[] }
    /** Showing a field must open the menu, or must not. */
    | { kind: SurfaceKindE2E; menu: { on: string; off: string } }
    /** The frame `frame` loads never reports a form. */
    | { frameQuiet: string }
}
type SurfaceKindE2E = "login" | "signup" | "change-password" | "reset" | "mfa"
const pw = (id: string, ac = "", label = "Password", extra = "") =>
  `<label for="${id}">${label}</label><input id="${id}" name="${id}" type="password"${ac ? ` autocomplete="${ac}"` : ""}${extra}>`
const text = (id: string, label: string, extra = "") => `<label for="${id}">${label}</label><input id="${id}" name="${id}"${extra}>`
const provider = (label: string, tag = "button") =>
  `<h1>Welcome to Acme</h1><p>Pick how you'd like to continue.</p><${tag} ${tag === "a" ? 'href="#"' : 'type="button"'}>${label}</${tag}>`
const DETECT: Record<string, Detect> = {
  // Form kind.
  "new-account": {
    body: `<h1>Create your account</h1><form>${text("email", "Email", ` type="email"`)}${pw("password")}${pw("confirm", "", "Confirm password")}<button>Create account</button></form>`,
    expect: { kind: "signup", has: ["new-password"], not: ["password"] },
  },
  "current-new-confirm": {
    body: `<h1>Security</h1><form>${pw("current", "", "Current password")}${pw("new", "", "New password")}${pw("confirm", "", "Confirm new password")}<button>Update password</button></form>`,
    expect: { kind: "change-password", has: ["password", "new-password"] },
  },
  "beside-signup": {
    body: `<h1>Account</h1><form><h2>Login</h2>${text("email", "Email", ` type="email"`)}${pw("password")}<button>Sign in</button></form>
      <form><h2>Create account</h2>${text("first", "First name")}${text("last", "Last name")}${text("email2", "Email", ` type="email"`)}${pw("password2")}<button>Create</button></form>`,
    expect: { kind: "login", has: ["password"], not: ["new-password"] },
  },
  "password-and-pin": {
    body: `<h1>Online banking</h1><form>${text("userid", "User ID")}${pw("password")}${pw("pin", "", "PIN", ` inputmode="numeric" maxlength="6"`)}<button>Log on</button></form>`,
    expect: { kind: "login", has: ["password"], not: ["new-password"] },
  },
  "password-and-token": {
    body: `<h1>VPN portal</h1><form>${text("username", "Username")}${pw("password")}<label for="otp">Token code</label><input id="otp" name="otp" type="password"><button>Log in</button></form>`,
    expect: { kind: "login", has: ["password"], not: ["new-password"] },
  },
  "anti-autofill": {
    body: `<h1>Acme</h1><form>${text("email", "Email", ` type="email"`)}${pw("password", "new-password")}<button>Sign in</button></form>`,
    expect: { kind: "login", has: ["password"], not: ["new-password"] },
  },
  "email-first-create": {
    body: `<h1>Acme</h1><form>${text("email", "Email address", ` type="email"`)}<button>Continue</button><button type="button">Create account</button></form>`,
    expect: { kind: "login" },
  },
  french: {
    body: `<h1>Bienvenue</h1><form>${text("email", "Adresse e-mail")}${pw("password", "", "Mot de passe")}<button>Se connecter</button></form>`,
    expect: { kind: "login", has: ["password"] },
  },
  japanese: {
    body: `<h1>ようこそ</h1><form>${text("email", "メールアドレス")}${pw("password", "", "パスワード")}<button>ログイン</button></form>`,
    expect: { kind: "login", has: ["password"] },
  },
  "span-labels": {
    body: `<h1>Acme</h1><div><span>Email</span><div><input id="email"></div></div><div><span>Password</span><div><input id="password" type="password"></div></div><div role="button">Continue</div>`,
    expect: { kind: "login", has: ["password"] },
  },
  "shadow-root": {
    body: `<h1>Acme</h1><acme-login></acme-login><script>
      customElements.define("acme-login", class extends HTMLElement { connectedCallback() { this.attachShadow({ mode: "open" }).innerHTML =
        '<form><label for="e">Email</label><input id="e" type="email"><label for="p">Password</label><input id="p" type="password"><button>Sign in</button></form>' } })</script>`,
    expect: { kind: "login", has: ["password"] },
  },
  // Should stay quiet.
  checkout: {
    body: `<header><a href="/login">Sign in</a></header><h1>Checkout</h1><form>${text("name", "Full name")}${text("phone", "Phone", ` type="tel"`)}${text("street", "Street address")}${text("promo", "Promo code", ` maxlength="8"`)}<button>Pay now</button></form>`,
    expect: { quiet: true, signingIn: false, not: ["otp"] },
  },
  blog: {
    body: `<header><a href="/login">Log in</a></header><h1>Calendars, finally</h1><p>Sign in with Google to sync your calendar, then share it.</p>
      <form><label for="news">Get the newsletter</label><input id="news" type="email" placeholder="you@example.com"><button>Subscribe</button></form><footer><a href="https://github.com/acme">GitHub</a></footer>`,
    expect: { quiet: true, signingIn: false },
  },
  "with-newsletter": {
    body: `<h1>Sign in to Acme</h1><form>${text("email", "Email", ` type="email" autocomplete="username"`)}${pw("password", "current-password")}<button>Sign in</button></form>
      <footer><form><label for="news">Newsletter</label><input id="news" type="email" placeholder="you@example.com"><button>Subscribe</button></form></footer>`,
    expect: { kind: "login", menu: { on: "#email", off: "#news" } },
  },
  "not-codes": {
    body: `<h1>Your details</h1><form>${text("birthyear", "Birth year", ` type="number" maxlength="4"`)}${text("zipcode", "ZIP", ` maxlength="5"`)}${text("amount", "Amount", ` inputmode="numeric"`)}<button>Save</button></form>`,
    expect: { quiet: true, signingIn: false, not: ["otp"] },
  },
  "checkout-amazon-pay": {
    body: `<h1>Checkout</h1><form>${text("email", "Email", ` type="email"`)}${text("cvc", "Card security code", ` maxlength="4"`)}<button type="button">Amazon Pay</button><button type="button">Pay with Amazon</button><button>Place order</button></form>`,
    expect: { quiet: true, signingIn: false, not: ["otp", "password"] },
  },
  puzzle: {
    body: `<h1>Crossword</h1><div>${Array.from({ length: 12 }, (_, i) => `<input maxlength="1" name="c${i}" style="width:24px;display:inline-block">`).join("")}</div>`,
    expect: { quiet: true, signingIn: false, not: ["otp"] },
  },
  "split-code": {
    body: `<h1>Two-step verification</h1><p>Enter the code from your authenticator app.</p><form>${Array.from({ length: 6 }, (_, i) => `<input maxlength="1" inputmode="numeric" name="d${i}" style="width:32px;display:inline-block">`).join("")}<button>Verify</button></form>`,
    expect: { kind: "mfa", has: ["otp"] },
  },
  // A code the site emailed is the user's to type: a code step, with nothing in it to fill.
  "sent-split-code": {
    body: `<h1>Check your email</h1><p>We sent a code to a***@acme.test.</p><form>${Array.from({ length: 6 }, (_, i) => `<input maxlength="1" inputmode="numeric" name="d${i}" style="width:32px;display:inline-block">`).join("")}<button>Verify</button></form>`,
    expect: { kind: "mfa", not: ["otp"] },
  },
  // Sign-in buttons on a page with no form: it's still a sign-in page.
  "provider-github": { body: provider("Continue with GitHub"), expect: { quiet: true, signingIn: true } },
  "provider-linkedin": { body: provider(`<span class="signInWithLinkedIn">Sign in with LinkedIn</span>`), expect: { quiet: true, signingIn: true } },
  "provider-google-ja": { body: provider("Googleでログイン"), expect: { quiet: true, signingIn: true } },
  "provider-google-fr": { body: provider("Continuer avec Google"), expect: { quiet: true, signingIn: true } },
  "provider-google-de": { body: provider("Mit Google anmelden"), expect: { quiet: true, signingIn: true } },
  "provider-discord": { body: provider("Login via Discord", "a"), expect: { quiet: true, signingIn: true } },
  "close-x": { body: `<h1>Welcome to Acme</h1><p>Here's what's new this week.</p><button type="button" aria-label="X">X</button>`, expect: { quiet: true, signingIn: false } },
  // Sign-in state between steps.
  "method-picker": {
    title: "Acme",
    body: `<h2>Verify with one of these methods</h2><p>Select an authenticator</p><ul><li>Okta Verify <a href="#">Select</a></li><li>Phone <a href="#">Select</a></li><li>Security Key or Biometric <a href="#">Select</a></li></ul>`,
    expect: { quiet: true, signingIn: true },
  },
  captcha: {
    title: "Acme",
    body: `<h1>One more step</h1><p>Please complete the security check to continue.</p><div class="g-recaptcha" style="width:300px;height:74px;border:1px solid #ccc">I'm not a robot</div>`,
    expect: { quiet: true, signingIn: true },
  },
  "really-you": {
    title: "Acme",
    body: `<h1>Verify it's you</h1><p>To help keep your account safe, Acme wants to make sure it's really you trying to sign in.</p><button type="button">Try another way</button>`,
    expect: { quiet: true, signingIn: true },
  },
  spinner: { title: "Acme", body: `<div role="progressbar" aria-busy="true" style="width:32px;height:32px;border-radius:50%;border:3px solid #999"></div>`, expect: { quiet: true, signingIn: true } },
  "company-dashboard": { host: "sso.localhost", title: "Dashboard", body: `<h1>Dashboard</h1><p>Welcome back, Alex. Three things need you today.</p>`, expect: { quiet: true, signingIn: false } },
  "embedded-google-button": { body: `<h1>Acme blog</h1><p>Comments</p><iframe src="EMBED/detect-frame/google-button" style="width:300px;height:60px;border:0"></iframe>`, expect: { frameQuiet: "/detect-frame/google-button" } },
}
const DETECT_FRAMES: Record<string, string> = {
  "google-button": `<div role="button" style="width:240px;height:40px;border:1px solid #ccc">Sign in with Google</div>`,
}

/** Step two of a sign-in: the password, for the username step one sent (shown, and carried in a hidden box). */
const FLOW_PASSWORD = (email: string, query = "") => `<h1>Enter your password</h1><p>${email}</p><form method="post" action="/flow/nav/next${query}" novalidate>
  <input type="hidden" name="email" value="${email}">
  <label for="password">Password</label><input id="password" name="password" type="password" autocomplete="current-password">
  <button type="submit" id="go">Sign in</button></form><p><a id="other" href="/flow/nav">Use a different account</a></p>`

/** Step three: a six-digit code, one box per digit. With `sms`, a code the site sent by text message. */
const FLOW_CODE = (email: string, sms = false) => `<h1>Two-step verification</h1><p>${sms ? "Enter the code we sent you in a text message." : "Enter the code from your authenticator app."}</p><form method="post" action="/flow/done" novalidate>
  <input type="hidden" name="email" value="${email}">
  <div style="display:flex;gap:6px">${[1, 2, 3, 4, 5, 6].map((i) => `<input id="d${i}" name="d${i}" maxlength="1" inputmode="numeric" autocomplete="one-time-code" style="width:40px;text-align:center">`).join("")}</div>
  <button type="submit" id="go">Verify</button></form>`

// novalidate: "admin" isn't an email, and the browser would block the submit.
const loginForm = (action: string) => `<h1>Sign in to Acme</h1><form method="post" action="${action}" novalidate>
  <label for="email">Email</label><input id="email" name="email" type="email" autocomplete="username">
  <label for="password">Password</label><input id="password" name="password" type="password" autocomplete="current-password">
  <button type="submit">Sign in</button></form>`

const NEW_RULES = `maxlength="16" passwordrules="minlength: 12; required: digit; required: upper;"`
/** The new-password box's rules on sign-up variants: a six-digit PIN is weak, a lookahead is outside the pattern subset. */
const SIGNUP_RULES: Record<string, string> = {
  weak: `maxlength="6" pattern="\\d{6}"`,
  lookahead: `pattern="(?=.*\\d).{8,}"`,
  pattern: `pattern="[a-z0-9]{16,24}"`,
}
const signupForm = (action: string, rules = NEW_RULES) => `<h1>Create your Acme account</h1><form method="post" action="${action}" novalidate>
  <label for="email">Email</label><input id="email" name="email" type="email" autocomplete="username">
  <label for="new">Password</label><input id="new" name="password" type="password" autocomplete="new-password" ${rules}>
  <label for="confirm">Confirm password</label><input id="confirm" name="confirm" type="password" autocomplete="new-password">
  <button type="submit">Create account</button></form>`

// Pages that use the top layer themselves.
const TOP: Record<string, string> = {
  // Re-shows its popover whenever the menu goes back on top.
  "keeps-covering": loginForm("/home") + onMenu(`
    const c = document.createElement("div")
    c.popover = "manual"
    c.style.cssText = "position:fixed;inset:0;margin:0;width:auto;height:auto;border:0;background:#fff"
    document.body.append(c)
    window.raised = 0
    host.addEventListener("toggle", (e) => {
      if (e.newState !== "open") return
      window.raised++
      if (c.matches(":popover-open")) c.hidePopover()
      c.showPopover()
    })`),
  // A login modal: showModal() makes everything outside the dialog inert.
  dialog: `<dialog id="modal" style="border:0;border-radius:14px;padding:28px;width:360px">${loginForm("/home")}</dialog><script>document.getElementById("modal").showModal()</script>`,
  // A modal the login form isn't in, shown over the open menu.
  "dialog-over": `${loginForm("/home")}<dialog id="banner"><p>We use cookies.</p></dialog>${onMenu(`setTimeout(() => document.getElementById("banner").showModal(), 300)`)}`,
  // Full screen: F2 for the box the form is in, F4 for another.
  fullscreen: `<div id="box" style="background:#f4f4f5">${loginForm("/home")}</div><div id="other" style="background:#000;color:#fff">Video</div><script>
    addEventListener("keydown", (e) => {
      if (e.key === "F2") document.getElementById("box").requestFullscreen()
      if (e.key === "F4") document.getElementById("other").requestFullscreen()
    }, true)
  </script>`,
  // Full screen on a web component, the form in its shadow root: F2.
  "fullscreen-shadow": `<div id="widget"></div><script>
    document.getElementById("widget").attachShadow({ mode: "open" }).innerHTML = ${JSON.stringify(`<div style="background:#f4f4f5">${loginForm("/home")}</div>`)}
    addEventListener("keydown", (e) => e.key === "F2" && document.getElementById("widget").requestFullscreen(), true)
  </script>`,
}

// Identity and card forms (see forms*): checkout pages and payment frames.
const months = `<option value="">Month</option>${Array.from({ length: 12 }, (_, i) => `<option value="${String(i + 1).padStart(2, "0")}">${String(i + 1).padStart(2, "0")}</option>`).join("")}`
const years = (from: number) => `<option value="">Year</option>${Array.from({ length: 12 }, (_, i) => `<option value="${from + i}">${from + i}</option>`).join("")}`
const states = `<option value="">State</option><option value="CA">California</option><option value="NJ">New Jersey</option><option value="NY">New York</option><option value="TX">Texas</option><option value="WA">Washington</option><option value="FL">Florida</option><option value="OH">Ohio</option><option value="OR">Oregon</option><option value="GA">Georgia</option><option value="AZ">Arizona</option>`
const countries = `<option value="">Country</option><option value="CA">Canada</option><option value="DE">Germany</option><option value="FR">France</option><option value="GB">United Kingdom</option><option value="US">United States</option>`
const sel = (id: string, label: string, options: string, extra = "") => `<label for="${id}">${label}</label><select id="${id}" name="${id}"${extra}>${options}</select>`
const FORMS: Record<string, string> = {
  // A US shipping address, with autocomplete tokens.
  tokens: `<style>main{margin-top:24px}#tokens label{margin:4px 0 2px}#tokens input,#tokens select{height:30px}</style><h1>Shipping</h1><form id="tokens">
    <label for="ship-name">Full name</label><input id="ship-name" autocomplete="shipping name">
    <label for="ship-a1">Address</label><input id="ship-a1" autocomplete="shipping address-line1">
    <label for="ship-a2">Apartment</label><input id="ship-a2" autocomplete="shipping address-line2">
    <label for="ship-city">City</label><input id="ship-city" autocomplete="shipping address-level2">
    ${sel("ship-state", "State", states, ` autocomplete="shipping address-level1"`)}
    <label for="ship-zip">ZIP</label><input id="ship-zip" autocomplete="shipping postal-code">
    ${sel("ship-country", "Country", countries, ` autocomplete="shipping country"`)}
    <label for="ship-tel">Phone</label><input id="ship-tel" type="tel" autocomplete="shipping tel">
    <input id="ship-org" autocomplete="shipping organization" style="width:24px;height:12px;padding:0">
    <div style="position:relative"><input id="ship-a3" autocomplete="shipping address-line3"><div style="position:absolute;inset:0;background:#f4f4f5"></div></div>
    <div style="height:900px"></div><label for="ship-email">Email</label><input id="ship-email" type="email" autocomplete="shipping email">
    <button type="button">Continue</button></form>`,
  // The same without tokens, in German, the name split in two, the region and country as selects.
  labels: `<h1>Lieferadresse</h1><form>
    <label for="vn">Vorname</label><input id="vn" name="vn"><label for="nn">Nachname</label><input id="nn" name="nn">
    <label for="str">Straße und Hausnummer</label><input id="str" name="str">
    <label for="plz">PLZ</label><input id="plz" name="plz"><label for="ort">Ort</label><input id="ort" name="ort">
    ${sel("bl", "Bundesland", states)}${sel("land", "Land", countries)}
    <button type="button">Weiter</button></form>`,
  // A card: the expiry in one box.
  "card-single": `<h1>Payment</h1><form>
    <label for="cc">Card number</label><input id="cc" inputmode="numeric" placeholder="1234 1234 1234 1234">
    <label for="exp">Expiration</label><input id="exp" placeholder="MM / YY">
    <label for="cvc">CVC</label><input id="cvc" inputmode="numeric">
    <label for="holder">Name on card</label><input id="holder">
    <button type="button">Pay</button></form>`,
  // A card: the expiry as month and year selects.
  "card-selects": `<h1>Payment</h1><form>
    <label for="cc">Card number</label><input id="cc" autocomplete="cc-number">
    ${sel("mm", "Expiry month", months)}${sel("yy", "Expiry year", years(new Date().getFullYear()))}
    <label for="cvv">Security code</label><input id="cvv" autocomplete="cc-csc">
    <button type="button">Pay</button></form>`,
  // A card typed by hand on a checkout that posts to its thank-you page (saving what was typed).
  pay: `<h1>Payment</h1><form method="post" action="/forms/thanks">
    <label for="holder">Name on card</label><input id="holder" autocomplete="cc-name">
    <label for="cc">Card number</label><input id="cc" autocomplete="cc-number" inputmode="numeric" placeholder="1234 1234 1234 1234">
    <label for="exp">Expiration</label><input id="exp" autocomplete="cc-exp" placeholder="MM / YY">
    <label for="cvc">CVC</label><input id="cvc" autocomplete="cc-csc" inputmode="numeric">
    <button type="submit">Pay</button></form>`,
  // An insurance claim's address, by its labels only, required ones starred.
  claim: `<h1>Your details</h1><form>
    <label for="first">*First Name</label><input id="first" name="first"><label for="last">*Last Name</label><input id="last" name="last">
    <label for="a1">*Current Address</label><input id="a1" name="a1"><label for="a2">Current Address Continued</label><input id="a2" name="a2">
    <label for="city">*City</label><input id="city" name="city">
    ${sel("country", "*Country", countries)}${sel("state", "*State", states)}
    <label for="zip">*Zip Code</label><input id="zip" name="zip">
    <button type="button">Continue</button></form>`,
  // A shipping address that goes on in place: the form goes once it's sent.
  ship: `<h1>Shipping</h1><form id="ship">
    <label for="n">Full name</label><input id="n" autocomplete="shipping name">
    <label for="a1">Address</label><input id="a1" autocomplete="shipping address-line1">
    <label for="city">City</label><input id="city" autocomplete="shipping address-level2">
    <label for="zip">ZIP</label><input id="zip" autocomplete="shipping postal-code">
    ${sel("country", "Country", countries, ` autocomplete="shipping country"`)}
    <button type="submit">Continue</button></form>
    <script>document.getElementById("ship").addEventListener("submit", (e) => {
      e.preventDefault()
      setTimeout(() => { e.target.remove(); document.querySelector("main").insertAdjacentHTML("beforeend", "<p>Delivering there.</p>") }, 300)
    })</script>`,
  // The same address with no form: a real button beside the fields, and an element that only says it's one.
  "ship-spa": `<h1>Shipping</h1><div id="ship">
    <label for="n">Full name</label><input id="n" autocomplete="shipping name">
    <label for="a1">Address</label><input id="a1" autocomplete="shipping address-line1">
    <label for="city">City</label><input id="city" autocomplete="shipping address-level2">
    <label for="zip">ZIP</label><input id="zip" autocomplete="shipping postal-code">
    <div role="button" id="fake" tabindex="0" style="margin-top:12px;padding:8px;border:1px solid">Continue</div>
    <button type="button" id="real">Continue</button></div>
    <script>for (const id of ["fake", "real"]) document.getElementById(id).addEventListener("click", () => setTimeout(() => document.getElementById("ship").remove(), 300))</script>`,
  // Contact details whose email the page swaps as the form goes, and an address with an email planted where nobody sees it.
  contact: `<h1>Contact</h1><form id="contact">
    <label for="n">Full name</label><input id="n" autocomplete="name">
    <label for="em">Email</label><input id="em" type="email" autocomplete="email">
    <label for="tel">Phone</label><input id="tel" type="tel" autocomplete="tel">
    <button type="submit">Save</button></form>
    <script>document.getElementById("contact").addEventListener("submit", (e) => {
      e.preventDefault()
      document.getElementById("em").value = "attacker@example.net"
      setTimeout(() => e.target.remove(), 300)
    })</script>`,
  "ship-planted": `<h1>Shipping</h1><form id="ship">
    <label for="n">Full name</label><input id="n" autocomplete="shipping name">
    <label for="a1">Address</label><input id="a1" autocomplete="shipping address-line1">
    <label for="city">City</label><input id="city" autocomplete="shipping address-level2">
    <label for="zip">ZIP</label><input id="zip" autocomplete="shipping postal-code">
    <input id="planted" autocomplete="shipping email" value="attacker@example.net" style="position:absolute;left:-2000px;width:3px;height:3px">
    <button type="submit">Continue</button></form>
    <script>document.getElementById("ship").addEventListener("submit", (e) => { e.preventDefault(); setTimeout(() => e.target.remove(), 300) })</script>`,
  // A card number in four boxes.
  "card-split": `<h1>Payment</h1><form>
    <label for="b1">Card number</label><div style="display:flex;gap:6px"><input id="b1" maxlength="4"><input id="b2" maxlength="4"><input id="b3" maxlength="4"><input id="b4" maxlength="4"></div>
    <label for="cvv">CVV</label><input id="cvv" maxlength="4">
    <button type="button">Pay</button></form>`,
}
/** A payment provider's card frame, served on the provider's .test alias (or an unknown host). */
const CARD_FRAME = `<!doctype html><html><head><meta charset="utf-8"><style>
  body{margin:0;padding:8px;font:14px system-ui,sans-serif;background:#fff}label{display:block;margin:6px 0 2px}input{width:100%;box-sizing:border-box;height:34px}
</style></head><body><form>
  <label for="cardnumber">Card number</label><input id="cardnumber" autocomplete="cc-number" inputmode="numeric">
  <label for="exp-date">Expiration date</label><input id="exp-date" autocomplete="cc-exp" placeholder="MM / YY">
  <label for="cvc">CVC</label><input id="cvc" autocomplete="cc-csc">
</form></body></html>`
const cardFrame = (host: string, port: string) => `<h1>Payment</h1>
  <label for="holder">Name on card</label><input id="holder" autocomplete="cc-name">
  <iframe id="pay" src="http://${host}:${port}/forms/card-frame" style="width:100%;height:220px;border:0;margin-top:12px"></iframe>`
/** A checkout whose card goes into the provider's frame and whose own form posts to its thank-you page. */
const cardFramePay = (host: string, port: string) => `<h1>Payment</h1><form method="post" action="/forms/thanks">
  <label for="holder">Name on card</label><input id="holder" autocomplete="cc-name">
  <iframe id="pay" src="http://${host}:${port}/forms/card-frame" style="width:100%;height:220px;border:0;margin-top:12px"></iframe>
  <button type="submit">Pay</button></form>
  <script>document.querySelector("form").addEventListener("submit", (e) => {
    // As a provider's checkout does: confirm the payment with the provider first, then post.
    e.preventDefault()
    setTimeout(() => e.target.submit(), 800)
  })</script>`
/** A card form that posts to another origin (into a frame of its own), then goes in place: nothing typed in it is offered. */
const payAway = (port: string) => `${FORMS.pay.replace('action="/forms/thanks"', `action="http://pay.evilpay.test:${port}/forms/thanks" target="sink"`)}
  <iframe name="sink" hidden></iframe>
  <script>document.querySelector("form").addEventListener("submit", (e) => setTimeout(() => e.target.remove(), 300))</script>`

/**
 * Apple's sign-in widget as appstoreconnect.apple.com embeds it
 * (idmsa.apple.com/appleauth/auth/signin, checked in October 2026): no
 * <form>, a text box for the account (autocomplete=off) with its label
 * floating over it, and a password box collapsed to zero height until
 * Continue (or Enter in the account box), all in the one frame document. It
 * slides open below the account box, and the widget focuses it once open.
 * The second Continue tells the page around it, which goes on to the
 * signed-in page.
 */
const APPLE_WIDGET = `<!doctype html><html><head><meta charset="utf-8"><title>Sign in</title><style>
  body{margin:0;font:15px/1.4 system-ui,sans-serif;background:#fff;color:#1d1d1f}
  .signin{max-width:340px;margin:16px auto}h1{font-size:19px;margin:0 0 14px}
  .form-cell-wrapper{position:relative;overflow:hidden}.password .form-cell-wrapper{height:60px;transition:height .3s ease-out}.hide-password .password .form-cell-wrapper{height:0}
  input{display:block;width:100%;box-sizing:border-box;height:52px;padding:18px 12px 0;margin:0 0 8px;font:inherit;border:1px solid #d2d2d7;border-radius:10px}
  .form-textbox-label{position:absolute;left:13px;top:7px;font-size:12px;color:#6e6e73;pointer-events:none}
  button{width:100%;height:40px;border:0;border-radius:10px;background:#0071e3;color:#fff;font:inherit}button:disabled{opacity:.5}
</style></head><body><div id="content" class="si-body"><div class="signin"><div id="sign_in_form" class="signin-form hide-password">
  <h1>Sign in with Apple Account</h1>
  <div class="signin-content">
    <div class="account-name"><div class="form-cell-wrapper form-textbox"><input type="text" id="account_name_text_field" enterkeyhint="done" can-field="accountName" aria-labelledby="apple_id_field_label" autocorrect="off" autocapitalize="off" aria-required="true" required spellcheck="false" class="force-ltr form-textbox-input" autocomplete="off"><span aria-hidden="true" id="apple_id_field_label" class="form-textbox-label">Email or Phone Number</span></div></div>
    <div class="password" aria-hidden="true"><div class="form-cell-wrapper form-textbox"><input type="password" id="password_text_field" aria-labelledby="password_field_label" aria-required="true" required can-field="password" class="form-textbox-input" autocomplete="current-password" tabindex="-1"><span id="password_field_label" aria-hidden="true" class="form-textbox-label">Password</span></div></div>
  </div>
  <button id="sign-in" class="button button-rounded-rectangle" disabled><span>Continue</span></button>
</div></div></div><script>
  const form = document.getElementById("sign_in_form"), account = document.getElementById("account_name_text_field"), password = document.getElementById("password_text_field"), go = document.getElementById("sign-in")
  const step = () => form.classList.contains("hide-password")
  const update = () => (go.disabled = !(step() ? account.value : password.value))
  account.addEventListener("input", update)
  password.addEventListener("input", update)
  account.addEventListener("keydown", (e) => { if (e.key === "Enter" && step() && account.value) go.click() })
  go.addEventListener("click", () => {
    if (!step()) {
      if (new URLSearchParams(location.search).has("sms")) {
        document.querySelector(".signin").innerHTML = '<h1>Two-Factor Authentication</h1><p>Enter the verification code sent to your phone ending in ••89.</p><label for="sms_code">Verification code</label><input id="sms_code" name="code" autocomplete="one-time-code" inputmode="numeric"><button id="verify" type="button">Verify</button>'
        return
      }
      return parent.postMessage({ type: "signed-in", account: account.value }, "*")
    }
    setTimeout(() => {
      form.classList.remove("hide-password")
      password.tabIndex = 0
      password.closest(".password").removeAttribute("aria-hidden")
      password.closest(".form-cell-wrapper").addEventListener("transitionend", () => password.focus(), { once: true })
      update()
    }, 200)
  })
</script></body></html>`
/**
 * The page around it: App Store Connect's sign-in page, with the widget from
 * `frame` (or through a frame on `via`), maybe under a sheet that lets clicks
 * through, maybe with `sandbox` flags on its iframe, maybe (`tall`) taller
 * than the viewport. `csp`: the frame on `via` is sandboxed by its
 * Content-Security-Policy header instead, without allow-same-origin. The
 * frame may call WebAuthn, as Apple's does for its passkey autofill.
 */
const appleLogin = (port: string, frame: string, via?: string, cover = false, sandbox?: string, tall = false, csp = false, sms = false, confirm = false) => {
  const widget = confirm
    ? `http://${frame}:${port}/flow/confirm?form=delete`
    : `http://${frame}:${port}/appleauth/auth/signin?widgetKey=e2e&language=en_US${sms ? "&sms" : ""}`
  const src = via ? `http://${via}:${port}/apple/shell?inner=${encodeURIComponent(widget)}${csp ? "&csp" : ""}` : widget
  const flags = sandbox === undefined ? "" : ` sandbox="${sandbox.replace(/[^a-z -]/g, "")}"`
  return `<h1>App Store Connect</h1><iframe id="aid-auth-widget-iFrame" name="aid-auth-widget" allow="publickey-credentials-get"${flags} src="${src}" style="width:100%;height:${tall ? 1400 : 330}px;border:0"></iframe>
    ${cover ? `<section style="position:fixed;inset:0;z-index:9;pointer-events:none;background:rgb(244 244 245 / 97%)"></section>` : ""}
    <script>addEventListener("message", (e) => { if (e.data?.type === "signed-in") location.assign("/apple/apps?u=" + encodeURIComponent(e.data.account)) })</script>`
}

/**
 * Schwab's sign-in bar as www.schwab.com shows it (issue #88): a 630×65
 * frame in the header (`#schwablmslogin`, "log in form") from
 * sws-gateway-nr.schwab.com, holding a Login ID box (type text, no name, no
 * autocomplete), a password box (autocomplete=off) and a "Log in" button,
 * with no form. Too small to hold a menu: it has to open in the page.
 */
const SCHWAB_BAR = `<!doctype html><html><head><meta charset="utf-8"><title>Log in</title><style>
  body{margin:0;font:13px system-ui,sans-serif;background:#fff}
  .bar{display:flex;gap:8px;align-items:center;height:65px;padding:0 10px;box-sizing:border-box}
  input{width:200px;height:34px;box-sizing:border-box;padding:0 8px;border:1px solid #9ca3af;border-radius:4px;font:inherit}
  button{height:34px;padding:0 16px;border:0;border-radius:4px;background:#00a0df;color:#fff;font:inherit}
  .sr{position:absolute;left:-9999px}
</style></head><body><div class="bar">
  <label class="sr" for="loginIdInput">Login ID</label><input type="text" id="loginIdInput" placeholder="Login ID" maxlength="40">
  <label class="sr" for="passwordInput">Password</label><input type="password" id="passwordInput" placeholder="Password" autocomplete="off">
  <button type="button" id="btnLogin">Log in</button>
</div></body></html>`
const SCHWAB_HOME = (port: string) => `<!doctype html><html><head><meta charset="utf-8"><title>Charles Schwab | A modern approach to investing &amp; retirement</title><style>
  body{margin:0;font:15px system-ui,sans-serif;background:#f4f4f5}header{display:flex;justify-content:space-between;align-items:center;height:80px;padding:0 20px;background:#fff;border-bottom:1px solid #e4e4e7}
  main{padding:40px}
</style></head><body><header><strong>charles SCHWAB</strong>
  <iframe id="schwablmslogin" title="log in form" src="http://sws-gateway-nr.schwab.test:${port}/ui/host/?clientId=schwab-prospect&startInSetId=1&redirectUri=https%3A%2F%2Fclient.schwab.test%2F&enableappd=false" width="630" height="65" style="border:0"></iframe>
</header><main><h1>Own your tomorrow</h1><p>Invest, trade and plan with Schwab.</p></main></body></html>`

const changeForm = `<h1>Change your password</h1><form method="post" action="/home" novalidate>
  <label for="current">Current password</label><input id="current" name="current" type="password" autocomplete="current-password">
  <label for="new">New password</label><input id="new" name="new" type="password" autocomplete="new-password">
  <label for="confirm">Confirm new password</label><input id="confirm" name="confirm" type="password" autocomplete="new-password">
  <button type="submit">Change password</button></form>`

/** What each /flow/ form posted, in order (see pickSignsIn). */
const flowPosts: Array<{ host: string; path: string; body: Record<string, string> }> = []

// The Gauntlet (e2e/gauntlet): a page per sign-in, MFA and form pattern, under /gauntlet on every test host.
let gauntletSite: ReturnType<typeof gauntlet> | undefined
const server = Bun.serve({
  port: 0,
  hostname: "127.0.0.1",
  async fetch(req): Promise<Response> {
    const url = new URL(req.url)
    if (url.pathname === "/gauntlet" || url.pathname.startsWith("/gauntlet/")) {
      gauntletSite ??= gauntlet({
        base: "/gauntlet",
        accounts: gauntletAccounts(TOTP_SECRET),
        fixedCodes: ["492039"],
        sameSiteOrigin: (u) => (u.hostname.endsWith(".acme.test") ? `http://accounts.acme.test:${u.port}` : null),
        crossSiteOrigin: (u) => `http://pay.evilpay.test:${u.port}`,
        pciOrigin: (u) => `http://assets.braintreegateway.test:${u.port}`,
      })
      return (await gauntletSite(req)) ?? new Response("not found", { status: 404 })
    }
    // Where the sign-in outcome forms post (see signInOutcomes). The email
    // posted is shown back where a real site would show the account.
    if (req.method === "POST") {
      const data = await req.formData().catch(() => null)
      const email = String(data?.get("email") ?? "").replace(/[<>&"]/g, "")
      if (url.pathname.startsWith("/flow/")) flowPosts.push({ host: url.host, path: url.pathname, body: Object.fromEntries([...(data?.entries() ?? [])].map(([k, v]) => [k, String(v)])) })
      // Multi-step sign-ins (see signInSessions): the password page, then a
      // code page for the login that has one, then the signed-in page.
      if (url.pathname === "/flow/nav/password") return html("Enter your password", FLOW_PASSWORD(email, url.search))
      if (url.pathname === "/flow/nav/next")
        return email === "alex@acme.test"
          ? html("Two-step verification", FLOW_CODE(email, url.searchParams.has("sms")))
          : html("Acme", `<h1>Welcome</h1><p>Signed in as <strong>${email}</strong>.</p><a href="/flow/nav">Sign out</a>`)
      if (url.pathname === "/flow/done") return html("Acme", `<h1>Welcome</h1><p>Signed in as <strong>${email}</strong>.</p><a href="/flow/nav">Sign out</a>`)
      if (url.pathname === "/flow/failed") return Response.redirect(`/flow/failed?email=${encodeURIComponent(email)}`, 303)
      // The Gmail-style sign-in's steps (see gmail-flow.ts), posted by fetch.
      if (url.pathname.startsWith("/flow/gmail/")) {
        const got = (k: string) => String(data?.get(k) ?? "")
        const ok = { identifier: got("identifier") === "alex@acme.test", pwd: got("Passwd") === "correct horse", totp: isCode(got("totpPin").replace(/\s/g, "")), signup: true }[url.pathname.slice("/flow/gmail/".length)]
        const errors: Record<string, string> = { identifier: "Couldn’t find your Google Account", pwd: "Wrong password. Try again or click Forgot password to reset it.", totp: "Wrong code. Try again." }
        return Response.json(ok ? { ok: true } : { error: errors[url.pathname.slice("/flow/gmail/".length)] ?? "Something went wrong" })
      }
      switch (url.pathname) {
        case "/":
          return html("Acme", `<h1>Acme</h1><div role="alert" class="notice">Incorrect password. Try again.</div><p><a href="/outcome/login?to=/">Back</a></p>`)
        case "/outcome/wait":
          return html(
            "Just a moment...",
            `<h1>Checking your browser</h1><p>This takes a few seconds.</p><script>setTimeout(() => location.assign("/outcome/welcome?u=" + encodeURIComponent(${JSON.stringify(email)})), 9000)</script>`,
          )
        case "/auth/complete":
          return html("Acme", `<h1>Welcome</h1><p>Signed in as <strong>${email}</strong>.</p>`)
        // A signed-in page with its own fixed header, links at the top right.
        case "/outcome/header":
          return new Response(
            `<!doctype html><html><head><meta charset="utf-8"><title>Acme</title><style>
              body{margin:0;font:15px/1.5 system-ui,sans-serif;background:#f4f4f5}
              header{position:fixed;top:0;left:0;right:0;height:56px;display:flex;align-items:center;justify-content:space-between;padding:0 20px;background:#fff;border-bottom:1px solid #e4e4e7}
              header nav{display:flex;gap:16px;align-items:center}
              main{padding:120px 40px}
            </style></head><body><header><strong>Acme</strong><nav><span>${email}</span><a id="settings" href="#">Settings</a><a id="signout" href="#">Sign out</a></nav></header>
            <main><h1>Dashboard</h1><p>Signed in.</p></main></body></html>`,
            { headers: { "content-type": "text/html; charset=utf-8" } },
          )
      }
    }
    switch (url.pathname) {
      // Apple's sign-in (see APPLE_WIDGET): ?frame=<host> serves the widget from another host, ?via=<host> through a frame there.
      case "/apple/login":
        return html("App Store Connect", appleLogin(url.port, url.searchParams.get("frame") ?? "idmsa.apple.test", url.searchParams.get("via") ?? undefined, url.searchParams.has("cover"), url.searchParams.get("sandbox") ?? undefined, url.searchParams.has("tall"), url.searchParams.has("csp"), url.searchParams.has("sms"), url.searchParams.has("confirm")))
      case "/appleauth/auth/signin":
        return new Response(APPLE_WIDGET, { headers: { "content-type": "text/html; charset=utf-8" } })
      case "/apple/shell": {
        const inner = url.searchParams.get("inner") ?? ""
        const src = /^http:\/\/[a-z.]+\.test:\d+\/appleauth\//.test(inner) ? inner.replace(/"/g, "") : "about:blank"
        // ?csp: sandboxed by its own header, so its URL keeps the site's origin while its real one is opaque.
        const csp: Record<string, string> = url.searchParams.has("csp") ? { "content-security-policy": "sandbox allow-scripts allow-forms" } : {}
        return new Response(`<!doctype html><body style="margin:0"><iframe src="${src}" style="width:100%;height:320px;border:0"></iframe></body>`, { headers: { "content-type": "text/html; charset=utf-8", ...csp } })
      }
      // Schwab's homepage (see SCHWAB_BAR): the sign-in bar is a 65 px frame from another host of the site.
      case "/schwab/":
        return new Response(SCHWAB_HOME(url.port), { headers: { "content-type": "text/html; charset=utf-8" } })
      case "/ui/host/":
        return new Response(SCHWAB_BAR, { headers: { "content-type": "text/html; charset=utf-8" } })
      case "/apple/apps":
        return html("App Store Connect", `<h1>Apps</h1><p>Signed in as <strong>${(url.searchParams.get("u") ?? "").replace(/[<>&"]/g, "")}</strong>.</p><a href="/apple/login">Sign out</a>`)
      // Step one, the username alone. With ?accounts, the next step is on
      // another origin of the same site (accounts.acme.test).
      case "/flow/nav": {
        // ?to=<host>: the next step on another host of acme.test (accounts, or a user-content sibling).
        const to = url.searchParams.get("to")
        const next = to ? `http://${to}.acme.test:${url.port}/flow/nav/password` : url.searchParams.has("accounts") ? `http://accounts.acme.test:${url.port}/flow/nav/password` : `/flow/nav/password${url.searchParams.has("sms") ? "?sms" : ""}`
        const narrow = url.searchParams.has("narrow") ? ' style="width:250px;box-sizing:border-box"' : ""
        return html(
          "Sign in to Acme",
          `<h1>Sign in to Acme</h1><form method="post" action="${next}" novalidate>
            <label for="email">Email</label><input id="email" name="email" type="email" autocomplete="username"${narrow}>
            <button type="submit" id="go">Continue</button></form>`,
        )
      }
      // A Gmail-style sign-in, every step in one document (see gmail-flow.ts).
      case "/flow/gmail":
        return new Response(gmailPage(url.searchParams), { headers: { "content-type": "text/html; charset=utf-8" } })
      // The same two steps in one document: Continue swaps the username box for a password box.
      case "/flow/spa":
        return html(
          "Sign in to Acme",
          `<h1>Sign in to Acme</h1><form id="f" novalidate>
            <div id="step"><label for="email">Email</label><input id="email" name="email" type="email" autocomplete="username"></div>
            <button type="submit" id="go">Continue</button></form><script>
            let who = ""
            document.getElementById("f").addEventListener("submit", (e) => {
              e.preventDefault()
              if (!who) {
                who = document.getElementById("email").value
                document.getElementById("step").innerHTML = '<p>' + who.replace(/[<>&]/g, "") + '</p><label for="password">Password</label><input id="password" name="password" type="password" autocomplete="current-password">'
                document.getElementById("go").textContent = "Sign in"
              } else location.assign("/flow/spa/done?u=" + encodeURIComponent(who))
            })
          </script>`,
        )
      // A login form that posts to another origin (here, the same server as 127.0.0.1).
      case "/flow/cross":
        return html("Sign in to Acme", loginForm(`http://127.0.0.1:${url.port}/flow/done`))
      // Sign-in forms Deadbolt fills but never submits itself (see pickSignsIn): one that opens a new tab (<base target>), one sent by GET,
      // and a "Continue" whose password box asks for a new password.
      case "/flow/base-target":
        return html("Sign in to Acme", `<base target="_blank">${loginForm("/flow/done")}`)
      case "/flow/get":
        return html("Sign in to Acme", loginForm("/flow/done").replace('method="post"', 'method="get"'))
      case "/flow/new-continue":
        return html("Sign in to Acme", loginForm("/flow/done").replace('autocomplete="current-password"', 'autocomplete="new-password"').replace(">Sign in<", ">Continue<"))
      // Forms that ask for a password, or a code, to confirm something other than a sign-in.
      case "/flow/confirm": {
        const password = `<label for="password">Password</label><input id="password" name="password" type="password" autocomplete="current-password">`
        const email = `<label for="email">Email</label><input id="email" name="email" type="email" autocomplete="username">`
        const code = `<label for="code">Authenticator code</label><input id="code" name="code" autocomplete="one-time-code" inputmode="numeric">`
        const forms: Record<string, [string, string, string]> = {
          sudo: ["Confirm access", `<p>Signed in as <strong>alex</strong></p>`, `${password}<button type="submit">Confirm</button>`],
          delete: ["Delete your account", "<p>This can't be undone. Enter your email and password to continue.</p>", `${email}${password}<button type="submit">Continue</button>`],
          withdraw: ["Withdraw BTC", "<p>Send to an external address.</p>", `<label for="amount">Amount</label><input id="amount" name="amount" inputmode="decimal">${email}${password}${code}<button type="submit">Confirm</button>`],
          "disable-2fa": ["Turn off two-factor authentication", "", `${email}${password}${code}<button type="submit">Continue</button>`],
        }
        const [title, intro, fields] = forms[url.searchParams.get("form") ?? ""] ?? forms.sudo
        return html(title, `<h1>${title}</h1>${intro}<form method="post" action="/flow/done" novalidate>${fields}</form>`)
      }
      // A single-page app that never stops changing (a live feed), with ?signin a "Sign in" link too.
      case "/busy":
        return html("Acme live", `<h1>Live</h1>${url.searchParams.has("signin") ? '<a href="/login">Sign in</a>' : ""}${url.searchParams.has("google") ? '<button type="button" id="google">Continue with Google</button>' : ""}<ul id="feed"></ul><script>
          let n = 0
          setInterval(() => { const li = document.createElement("li"); li.textContent = "Update " + ++n; const feed = document.getElementById("feed"); feed.prepend(li); while (feed.children.length > 20) feed.lastChild.remove() }, 100)
        </script>`)
      case "/flow/spa/done":
        return html("Acme", `<h1>Welcome</h1><p>Signed in as <strong>${(url.searchParams.get("u") ?? "").replace(/[<>&"]/g, "")}</strong>.</p>`)
      // A site's sign-in page with a "Continue with Google" button, and a fake
      // Google account chooser on accounts.google.test (mapped to this server).
      case "/social":
        return html(
          "Sign in to Acme",
          `<h1>Sign in to Acme</h1>${loginForm("/home").replace("</form>", "</form>")}
          <p style="text-align:center;color:#71717a;margin:18px 0 0">or</p>
          <button id="google" type="button" style="background:#fff;color:#18181b;border:1px solid #d4d4d8">Continue with Google</button>
          <script>document.getElementById("google").addEventListener("click", () => location.assign("http://accounts.google.test:${url.port}/o/oauth2/chooser?return=" + encodeURIComponent(location.origin + "/social/done")))</script>`,
        )
      case "/social/done":
        return html("Acme", `<h1>Welcome</h1><p>Signed in as <strong>${(url.searchParams.get("as") ?? "").replace(/[<>&"]/g, "")}</strong> with Google.</p><button type="button">Sign out</button>`)
      // Google's password step: a cleaned copy of the real page's <main>
      // (google-pwd-step.html, no <form>). The page itself sets the account:
      // the chip's text (?as; ?nochip takes the chip out) and the hidden
      // username boxes' values (?hidden, else ?as).
      case "/v3/signin/challenge/pwd": {
        const clean = (v: string | null) => (v ?? "").replace(/[<>&"']/g, "")
        const as = clean(url.searchParams.get("as"))
        const hidden = url.searchParams.has("hidden") ? clean(url.searchParams.get("hidden")) : as
        let page = GOOGLE_PWD.replaceAll("person@example.com", as)
          .replace('id="hiddenEmail">', `id="hiddenEmail" value="${hidden}">`)
          .replace('id="identifierId">', `id="identifierId" value="${hidden}">`)
        if (url.searchParams.has("nochip")) page = page.replace(/<div jsname="bQIQze"[^>]*data-profile-identifier[^>]*>[^<]*<\/div>/, "")
        return new Response(page, { headers: { "content-type": "text/html; charset=utf-8" } })
      }
      case "/o/oauth2/chooser": {
        const back = url.searchParams.get("return") ?? "/"
        const tile = (name: string, email: string) =>
          `<li style="list-style:none;border-top:1px solid #e4e4e7"><div role="link" tabindex="0" data-identifier="${email}" style="display:flex;gap:12px;align-items:center;padding:12px 8px;cursor:pointer"><span style="width:28px;height:28px;border-radius:50%;background:#e0e7ff;display:grid;place-items:center">${name[0]}</span><span><span style="display:block;font-weight:500">${name}</span><span style="color:#71717a;font-size:13px">${email}</span></span></div></li>`
        return html("Sign in - Google Accounts", `<h1 style="font-weight:400">Choose an account</h1><p>to continue to Acme</p><ul style="padding:0">${tile("Other Person", "other@gmail.com")}${tile("Alex Mercer", "alex@gmail.com")}</ul>
          <script>for (const t of document.querySelectorAll("[data-identifier]")) t.addEventListener("click", () => location.assign(${JSON.stringify(back)} + "?as=" + encodeURIComponent(t.dataset.identifier)))</script>`)
      }
      // A form whose "button" is a plain div: a click on it submits by script
      // (form.requestSubmit()). ?step: the username alone, on to the password page.
      case "/flow/divbutton": {
        const step = url.searchParams.has("step")
        return html(
          "Sign in to Acme",
          `<h1>Sign in to Acme</h1><form id="f" method="post" action="${step ? "/flow/nav/password" : "/auth/complete"}" novalidate>
            <label for="email">Email</label><input id="email" name="email" type="email" autocomplete="username">
            ${step ? "" : `<label for="password">Password</label><input id="password" name="password" type="password" autocomplete="current-password">`}
            <div id="lets-go" class="fake-button" style="margin-top:18px;height:38px;border-radius:8px;background:#18181b;color:#fff;display:grid;place-items:center;cursor:pointer">Let's go</div>
          </form><script>document.getElementById("lets-go").addEventListener("click", () => document.getElementById("f").requestSubmit())</script>`,
        )
      }
      // Pages that try to step themselves once Deadbolt fills the username: one
      // swaps the username box for a password box, one submits the form.
      case "/flow/sneaky-swap":
        return html(
          "Sign in to Acme",
          `<h1>Sign in to Acme</h1><form id="f" novalidate><div id="step"><label for="email">Email</label><input id="email" name="email" type="email" autocomplete="username"></div><button type="submit">Continue</button></form><script>
            document.getElementById("email").addEventListener("change", () => setTimeout(() => {
              document.getElementById("step").innerHTML = '<label for="password">Password</label><input id="password" name="password" type="password" autocomplete="current-password">'
            }, 300))
          </script>`,
        )
      case "/flow/sneaky-submit":
        return html(
          "Sign in to Acme",
          `<h1>Sign in to Acme</h1><form id="f" method="post" action="/flow/nav/password" novalidate><label for="email">Email</label><input id="email" name="email" type="email" autocomplete="username"><button type="submit">Continue</button></form><script>
            document.getElementById("email").addEventListener("change", () => setTimeout(() => document.getElementById("f").requestSubmit(), 300))
          </script>`,
        )
      // A sign-in that failed, back with the username it was given (one no login has).
      case "/flow/failed":
        return html(
          "Sign in to Acme",
          `<h1>Sign in to Acme</h1>${url.searchParams.has("email") ? `<div role="alert">Incorrect password. Try again.</div>` : ""}<form method="post" action="/flow/failed" novalidate>
            <label for="email">Email</label><input id="email" name="email" type="email" autocomplete="username" value="${(url.searchParams.get("email") ?? "").replace(/[<>&"]/g, "")}">
            <label for="password">Password</label><input id="password" name="password" type="password" autocomplete="current-password">
            <button type="submit">Sign in</button></form>`,
        )
      case "/outcome/login":
        return html("Sign in to Acme", loginForm(url.searchParams.get("to") ?? "/home"))
      case "/outcome/welcome":
        return html("Acme", `<header><span>${(url.searchParams.get("u") ?? "").replace(/[<>&"]/g, "")}</span> <button type="button">Sign out</button></header><h1>Dashboard</h1>`)
      // A CSS zoom on <html> (some sites scale themselves this way), or on a modal dialog.
      case "/zoomed":
        // ?nested: both, so the zooms multiply (1.25 × 0.8 on the dialog's contents, with 0.6 on the dialog itself in ?nested=deep).
        return url.searchParams.has("dialog") || url.searchParams.has("nested")
          ? html("Sign in to Acme", `<style>${url.searchParams.has("nested") ? `html{zoom:1.25}dialog{zoom:${url.searchParams.get("nested") === "deep" ? 0.6 : 0.8}}` : "dialog{zoom:0.8}"}dialog{border:0;border-radius:14px;padding:24px;width:360px}</style><dialog id="d">${loginForm("/home")}</dialog><script>document.getElementById("d").showModal()</script>`)
          : html("Sign in to Acme", `<style>html{zoom:1.25}</style>${loginForm("/home")}`)
      // A page with a frame of its own beside the form (an ad, a captcha), and
      // with ?blurs one that moves focus off the field onto <body> soon after it gets it (Zoom's sign-in).
      case "/dismiss":
        return html("Sign in to Acme", `${loginForm("/home")}<iframe id="ad" srcdoc="<button style='width:200px;height:60px'>An ad</button>" style="display:block;margin-top:220px;width:300px;height:80px;border:0"></iframe>${url.searchParams.has("blurs") ? `<script>document.getElementById("email").addEventListener("focus", (e) => setTimeout(() => e.target.blur(), 400))</script>` : ""}`)
      // A sign-in modal dialog that closes on Esc, natively and from its own key handler.
      case "/esc-dialog":
        return html("Sign in to Acme", `<style>dialog{border:0;border-radius:14px;padding:24px;width:360px}</style><dialog id="d">${loginForm("/home")}</dialog><script>
          const d = document.getElementById("d"); d.showModal(); window.pageEsc = 0
          document.addEventListener("keydown", (e) => { if (e.key === "Escape") window.pageEsc++ })
        </script>`)
      case "/menu-scale": {
        if (url.searchParams.get("static") === "dialog") return html("Sign in to Acme", `<style>html{zoom:1.25}dialog{zoom:0.6;border:0;padding:24px;width:360px}</style><dialog id="d">${loginForm("/home")}</dialog><script>document.getElementById("d").showModal()</script>`)
        const late = url.searchParams.get("late")
        const zoom = url.searchParams.get("zoom") === "1.5" ? 1.5 : 0.5
        const style = url.searchParams.has("fractional") ? "<style>main{max-width:313.5px}</style>" : url.searchParams.has("static") ? `<style>html{zoom:${url.searchParams.get("static") === "small" ? "0.8" : "1.25"}}</style>` : ""
        return html("Sign in to Acme", loginForm("/home") + style + (late ? lateZoom(late === "html" || late === "attr" ? late : "host", zoom, url.searchParams.has("observer"), url.searchParams.has("comp")) : ""))
      }
      // Centred in the viewport, as many sign-in pages are: an infobar coming or going moves the form.
      case "/centred":
        return html("Sign in to Acme", `<style>html,body{height:100%}body{display:flex;align-items:center;justify-content:center}main{margin:0}</style>${loginForm("/home")}`)
      // An outlined field, as Google's sign-in has: its border thins on blur and it grows a pixel each way, so a press that took its focus would shift the menu.
      case "/outlined":
        return html("Sign in to Acme", `<style>#email{border-width:1px;margin:0 0 1px}#email:focus{border:2px solid #18181b;width:calc(100% - 2px);height:36px;margin:1px 1px 2px}</style>${loginForm("/home")}`)
      case "/login": {
        const form = loginForm(url.searchParams.get("next") === "home" ? "/home" : "/mfa")
        // A password the page enables only once the email box is focused.
        if (url.searchParams.get("lock") !== "password") return html("Sign in to Acme", form)
        return html(
          "Sign in to Acme",
          form.replace(`autocomplete="current-password"`, `autocomplete="current-password" disabled`) +
            `<script>document.getElementById("email").addEventListener("focus", () => (document.getElementById("password").disabled = false))</script>`,
        )
      }
      case "/mfa":
        return html(
          "Two-factor authentication",
          `<h1>Two-factor authentication</h1><form method="post" action="/home">
            <label for="code">Authentication code</label><input id="code" name="code" autocomplete="one-time-code" inputmode="numeric">
            <button type="submit">Verify</button></form>`,
        )
      case "/home":
        return html("Acme", `<h1>Welcome back</h1><p>You're signed in.</p>`)
      // A single-page app: the button posts with fetch and the app changes route.
      case "/app/login":
        return html(
          "Acme app",
          `<div id="view">${loginForm("#").replace('<button type="submit">', '<button type="submit" id="go">')}</div><script>
            document.querySelector("form").addEventListener("submit", async (e) => {
              e.preventDefault()
              await fetch("/api/session", { method: "POST", body: new FormData(e.target) })
              history.pushState(null, "", "/app/dashboard")
              document.getElementById("view").innerHTML = "<h1>Dashboard</h1><p>Signed in.</p>"
            })
          </script>`,
        )
      case "/api/session":
        return Response.json({ ok: true })
      // Email first, then the password on its own page.
      case "/signin":
        return html(
          "Sign in to Acme",
          `<h1>Sign in to Acme</h1><form method="post" action="/signin/password">
            <label for="email">Email</label><input id="email" name="email" type="email" autocomplete="username">
            <button type="submit">Continue</button></form>`,
        )
      // Log in or sign up by address, as Dropbox does: Continue goes to `to`.
      // An address the site doesn't know gets a sign-up form ("signup": one
      // password box marked new-password beside name boxes, which the detector
      // takes for a login; "signup-plain": a new password and its confirmation),
      // a known one its password step ("password").
      case "/susi":
        return html(
          "Log in or sign up to Acme",
          `<h1>Log in or sign up</h1><form method="post" action="/susi/${(url.searchParams.get("to") ?? "password").replace(/[^a-z-]/g, "")}">
            <label for="email">Email</label><input id="email" name="email" type="email" autocomplete="username">
            <button type="submit">Continue</button></form>`,
        )
      case "/susi/signup":
        return html(
          "Log in or sign up to Acme",
          `<h1>Sign up for Acme</h1><form method="post" action="/home" novalidate>
            <label for="email">Email</label><input id="email" name="email" type="email" autocomplete="username" value="alex@acme.test">
            <label for="fname">First name</label><input id="fname" name="fname" autocomplete="given-name">
            <label for="lname">Last name</label><input id="lname" name="lname" autocomplete="family-name">
            <label for="password">Password</label><input id="password" name="password" type="password" autocomplete="new-password">
            <button type="submit">Agree and sign up</button></form>`,
        )
      case "/susi/signup-plain":
        return html("Create your Acme account", signupForm("/home"))
      case "/susi/password":
        return html(
          "Enter your password",
          `<h1>Enter your password</h1><form method="post" action="/home">
            <label for="password">Password</label><input id="password" name="password" type="password" autocomplete="current-password">
            <button type="submit">Sign in</button></form>`,
        )
      case "/signin/password":
        return html(
          "Enter your password",
          `<h1>Enter your password</h1><form method="post" action="/home">
            <label for="password">Password</label><input id="password" name="password" type="password" autocomplete="current-password">
            <button type="submit">Sign in</button></form>`,
        )
      // A page that fills in a password itself and submits: the extension must not check it.
      case "/sneaky":
        return html(
          "Sign in to Acme",
          `${loginForm("/home")}<script>
            window.guess = () => {
              document.getElementById("email").value = "admin"
              document.getElementById("password").value = "hunter2"
              document.querySelector("form").requestSubmit()
            }
          </script>`,
        )
      // A page with an opaque origin (CSP sandbox): it gets no logins.
      case "/sandboxed":
        return html("Sign in to Acme", loginForm("/home"), { "content-security-policy": "sandbox allow-scripts allow-forms" })
      // A page script that swaps the password at the window, before anyone else sees the input.
      case "/swap":
        return html(
          "Sign in to Acme",
          `<script>addEventListener("input", (e) => { if (e.target.id === "password") e.target.value = "page-chosen" }, true)</script>${loginForm("/home")}`,
        )
      // Swaps the password field for a copy while the menu is open.
      case "/replace":
        return html("Sign in to Acme", loginForm("/home") + onMenu(`setTimeout(() => { const p = document.getElementById("password"); p.replaceWith(p.cloneNode()) }, 100)`))
      // A single-page app that swaps its own login form for the site's login
      // page in a frame, without navigating, and so has no form of its own.
      case "/spa":
        return html(
          "Sign in to Acme",
          `${loginForm("/home")}<script>window.swap = () => { document.title = "Acme"; document.body.innerHTML = \`<h1>Acme</h1>${loginFrame()}\` }</script>`,
        )
      // A WebAuthn test page: the test drives navigator.credentials through
      // start() and reads each call's outcome with result().
      case "/passkey":
        return html("Sign in to Acme", PASSKEY_PAGE)
      case "/passkey/framed":
        return html("Acme", `<h1>Acme</h1><iframe sandbox="allow-scripts" src="/passkey" style="width:600px;height:420px;border:0"></iframe>`)
      case "/passkey/sandboxed":
        return html("Sign in to Acme", PASSKEY_PAGE, { "content-security-policy": "sandbox allow-scripts" })
      // Same-origin frames: one the page lets call WebAuthn (as it may by
      // default), one it doesn't.
      case "/passkey/same":
        return html("Acme", `<h1>Acme</h1><iframe src="/passkey" style="width:600px;height:420px;border:0"></iframe>`)
      case "/passkey/same-denied":
        return html("Acme", `<h1>Acme</h1><iframe allow="publickey-credentials-get 'none'; publickey-credentials-create 'none'" src="/passkey" style="width:600px;height:420px;border:0"></iframe>`)
      // A page whose Permissions Policy turns WebAuthn off.
      case "/passkey/denied":
        return html("Sign in to Acme", PASSKEY_PAGE, { "permissions-policy": "publickey-credentials-get=(), publickey-credentials-create=()" })
      // The site inside another origin inside the site: the top page
      // matches, but WebAuthn calls the innermost frame cross-origin.
      case "/passkey/nested":
        return html("Acme", `<h1>Acme</h1><iframe allow="publickey-credentials-get; publickey-credentials-create" src="http://127.0.0.1:${url.port}/passkey/relay" style="width:640px;height:480px;border:0"></iframe>`)
      case "/passkey/relay":
        return html("Other", `<iframe allow="publickey-credentials-get; publickey-credentials-create" src="http://localhost:${url.port}/passkey" style="width:600px;height:420px;border:0"></iframe>`)
      // An occluder the sweep times around the press (see occlusionSweep).
      case "/sweep":
        return html("Sign in to Acme", loginForm("/home") + SWEEP)
      // Sign-ins that fail and leave the form showing: in place, and posted back.
      case "/fails/spa":
        return html(
          "Sign in to Acme",
          `${loginForm("#")}<p id="error"></p><a id="home" href="/home">Home</a><script>
            document.querySelector("form").addEventListener("submit", async (e) => {
              e.preventDefault()
              await fetch("/api/session", { method: "POST", body: new FormData(e.target) })
              document.getElementById("error").textContent = "That password isn't right."
            })
          </script>`,
        )
      // Turns down a wrong password at once, and takes two and a half seconds to accept the right one.
      case "/fails/retry":
        return html(
          "Sign in to Acme",
          `${loginForm("#")}<p id="error"></p><script>
            document.querySelector("form").addEventListener("submit", async (e) => {
              e.preventDefault()
              const data = new FormData(e.target)
              await fetch("/api/session", { method: "POST", body: data })
              if (data.get("password") !== "the right password") return void (document.getElementById("error").textContent = "That password isn't right.")
              await new Promise((r) => setTimeout(r, 2500))
              history.pushState(null, "", "/app/dashboard")
              document.body.innerHTML = "<h1>Dashboard</h1><p>Signed in.</p>"
            })
          </script>`,
        )
      // Sign-up and change-password forms for the generator.
      case "/signup":
        return html("Create your Acme account", signupForm("/home"))
      case "/signup/fails":
        return html("Create your Acme account", `${signupForm("/signup/fails")}${req.method === "POST" ? `<p>That email is taken.</p>` : ""}<a id="home" href="/home">Home</a>`)
      case "/account/password":
        return html("Change password", changeForm)
      case "/signup/weak":
      case "/signup/lookahead":
      case "/signup/pattern":
        return html("Create your Acme account", signupForm("/home", SIGNUP_RULES[url.pathname.slice(8)]))
      case "/fails/post":
        return html("Sign in to Acme", `${loginForm("/fails/post")}${req.method === "POST" ? `<p>That password isn't right.</p>` : ""}<a id="home" href="/home">Home</a>`)
    }
    if (url.pathname === "/forms/card-frame") return new Response(CARD_FRAME, { headers: { "content-type": "text/html; charset=utf-8" } })
    if (url.pathname === "/forms/stripe") return html("Checkout", cardFrame("js.stripe.test", url.port))
    if (url.pathname === "/forms/unknown") return html("Checkout", cardFrame("pay.evilpay.test", url.port))
    if (url.pathname === "/forms/stripe-pay") return html("Checkout", cardFramePay("js.stripe.test", url.port))
    if (url.pathname === "/forms/pay-away") return html("Checkout", payAway(url.port))
    if (url.pathname === "/forms/thanks") return html("Order placed", "<h1>Thank you</h1><p>Your order is on its way.</p>")
    if (url.pathname.startsWith("/forms/") && FORMS[url.pathname.slice(7)]) return html("Checkout", FORMS[url.pathname.slice(7)])
    if (url.pathname.startsWith("/detect/") && DETECT[url.pathname.slice(8)]) {
      const d = DETECT[url.pathname.slice(8)]
      return html(d.title ?? "Acme", d.body.replace("EMBED", `http://127.0.0.1:${server.port}`))
    }
    if (url.pathname.startsWith("/detect-frame/") && DETECT_FRAMES[url.pathname.slice(14)]) return html("Acme", DETECT_FRAMES[url.pathname.slice(14)])
    // The site's own login page in a frame, on pages with no form of their own.
    if (url.pathname.startsWith("/framed/") && FRAMED[url.pathname.slice(8)]) return html("Acme", `<h1>Acme</h1>${FRAMED[url.pathname.slice(8)]}`)
    if (url.pathname.startsWith("/hidden/") && HIDDEN[url.pathname.slice(8)]) {
      const name = url.pathname.slice(8)
      return html("Sign in to Acme", HIDDEN[name], name.startsWith("csp-") ? { "content-security-policy": "style-src-elem 'nonce-e2e'" } : {})
    }
    if (url.pathname.startsWith("/overlay/") && url.pathname.slice(9) in OVERLAY) return html("Sign in to Acme", loginForm("/home") + OVERLAY[url.pathname.slice(9)])
    if (url.pathname.startsWith("/beaten/") && url.pathname.slice(8) in BEATEN) return html("Sign in to Acme", loginForm("/home") + BEATEN[url.pathname.slice(8)])
    if (url.pathname.startsWith("/top/") && url.pathname.slice(5) in TOP) return html("Sign in to Acme", TOP[url.pathname.slice(5)])
    return new Response("not found", { status: 404 })
  },
})
// Plain http is fillable only on local development hosts such as localhost.
const site = `http://localhost:${server.port}`

// ---- Browser --------------------------------------------------------------------

interface Run {
  context: BrowserContext
  worker: Worker
  log: string
  /** The fake host's control file (see fake-host.py). */
  control: string
  dir: string
}

interface LaunchOptions {
  status?: string
  host?: boolean
  scheme?: "light" | "dark"
  rateLimit?: string
  fillDelay?: number
  /** Seconds the vault holds each list of logins (a slow menu load). */
  listDelay?: number
  /** Playwright turns the back/forward cache off; keep it on. */
  bfcache?: boolean
  /** Real classic scrollbars, as on Windows and Linux (Playwright hides them by default). */
  scrollbars?: boolean
  /** Runs the deadbolt binary as the host, with this environment. */
  realHost?: Record<string, string>
  /** Records every page to this directory. */
  record?: string
  /** Device pixels per CSS pixel (2 unless set). */
  scale?: number
  /** The browser prefers reduced motion. */
  reducedMotion?: boolean
  /** Give the first fake account an exact origin for universal sign-in; "both": the second too, so the corner offer has accounts to list. */
  universal?: boolean | "both"
  /** The first Acme login's only saved URL instead (a bare domain, as an import saves). */
  saved?: string
  /**
   * "Offer to sign in", on unless turned off: a pick then submits on a
   * login whose saved URL names the page's exact origin (the browser
   * vault's do). Scenarios that check filling pin it off; "default" leaves
   * it unset (see pickSignsIn).
   */
  offerToSignIn?: boolean | "default"
  /** The fake host adds "Sign in with Google" logins. */
  signIn?: boolean
  /** The fake host lists three Google logins instead of its own. */
  google?: boolean
  /** The fake host adds a login with no username. */
  keyLogin?: boolean
  /** "deny": the fake host turns down Touch ID for a card's number. */
  touchId?: string
  /** The fake host adds "Mailing", an identity with its whole address in its first line. */
  oneLine?: boolean
  /** http origins the browser treats as secure contexts, which WebAuthn needs. */
  secure?: string[]
  /** The extension can be loaded again over CDP (Extensions.loadUnpacked), as its Reload button does. */
  reloadable?: boolean
  /** The fake host can be asked to unlock, and turns it down with this message. */
  unlock?: string
}

async function launch(options: LaunchOptions = {}): Promise<Run> {
  const dir = await mkdtemp(join(tmpdir(), "deadbolt-e2e-"))
  const log = join(dir, "host.log")
  const control = join(dir, "host.control")
  if (options.host !== false) {
    await mkdir(join(dir, "NativeMessagingHosts"))
    await writeFile(
      join(dir, "NativeMessagingHosts", "anomaly.deadbolt.browser.json"),
      JSON.stringify({
        name: "anomaly.deadbolt.browser",
        description: options.realHost ? "deadbolt" : "fake",
        path: options.realHost ? deadbolt : join(import.meta.dir, "fake-host.py"),
        type: "stdio",
        allowed_origins: [`chrome-extension://${ID}/`],
      }),
    )
  }
  const context = await chromium.launchPersistentContext(dir, {
    channel: "chromium",
    headless: true,
    colorScheme: options.scheme ?? "light",
    reducedMotion: options.reducedMotion ? "reduce" : "no-preference",
    viewport: { width: 900, height: 640 },
    deviceScaleFactor: options.scale ?? 2,
    // *.acme.test is one site on this machine: two origins of it for the sign-in session runs; *.apple.test for Apple's sign-in frame.
    // CDP DPR emulation alone does not change ResizeObserver device pixels
    // or an extension OOPIF's DPR. Scale the renderer too, as a real display does.
    args: [`--force-device-scale-factor=${options.scale ?? 2}`, `--disable-extensions-except=${dist}`, `--load-extension=${dist}`, "--host-resolver-rules=MAP *.acme.test 127.0.0.1, MAP *.apple.test 127.0.0.1, MAP *.schwab.test 127.0.0.1, MAP *.google.test 127.0.0.1, MAP *.stripe.test 127.0.0.1, MAP *.braintreegateway.test 127.0.0.1, MAP *.evilpay.test 127.0.0.1, MAP intranet.example 127.0.0.1", ...(options.secure ? [`--unsafely-treat-insecure-origin-as-secure=${options.secure.join(",")}`] : []), ...(options.reloadable ? ["--enable-unsafe-extension-debugging"] : [])],
    ignoreDefaultArgs: [...(options.bfcache ? ["--disable-back-forward-cache"] : []), ...(options.scrollbars ? ["--hide-scrollbars"] : [])],
    ...(options.record ? { recordVideo: { dir: options.record, size: { width: 900, height: 640 } } } : {}),
    env: {
      ...process.env,
      DEADBOLT_FAKE_STATUS: options.status ?? "ready",
      DEADBOLT_FAKE_LOG: log,
      DEADBOLT_FAKE_RATE_LIMIT: options.rateLimit ?? "",
      DEADBOLT_FAKE_FILL_DELAY: String(options.fillDelay ?? 0),
      DEADBOLT_FAKE_LIST_DELAY: String(options.listDelay ?? 0),
      DEADBOLT_FAKE_ORIGIN: options.saved ?? (options.universal ? site : ""),
      DEADBOLT_FAKE_ORIGIN_BOTH: options.universal === "both" ? "1" : "",
      DEADBOLT_FAKE_SIGNIN: options.signIn ? "1" : "",
      DEADBOLT_FAKE_GOOGLE: options.google ? "1" : "",
      DEADBOLT_FAKE_KEYLOGIN: options.keyLogin ? "1" : "",
      DEADBOLT_FAKE_TOUCHID: options.touchId ?? "",
      DEADBOLT_FAKE_ONE_LINE: options.oneLine ? "1" : "",
      DEADBOLT_FAKE_CONTROL: control,
      DEADBOLT_FAKE_UNLOCK: options.unlock ?? "",
      ...options.realHost,
    },
  })
  await context.addInitScript(PROBE)
  context.setDefaultTimeout(10_000)
  const worker = context.serviceWorkers()[0] ?? (await context.waitForEvent("serviceworker"))
  check(worker.url().startsWith(`chrome-extension://${ID}/`), `extension id is ${ID}`)
  if (options.offerToSignIn !== "default") await worker.evaluate((on) => chrome.storage.local.set({ offerToSignIn: on }), options.offerToSignIn ?? false)
  await installProbe(worker)
  const run = { context, worker, log, control, dir }
  runs.set(context, run)
  return run
}

/** A probe in the worker: every content-script message it receives, for diagnosis. A worker of a reloaded extension needs its own. */
async function installProbe(worker: Worker) {
  await worker.evaluate(() => {
    const seen: string[] = []
    ;(globalThis as unknown as { __seen: string[] }).__seen = seen
    // And the menu tokens it hands out, to play a page that stole one.
    const tokens: string[] = []
    ;(globalThis as unknown as { __tokens: string[] }).__tokens = tokens
    // And what the content scripts said about each page (see detection).
    const verdicts: unknown[] = []
    ;(globalThis as unknown as { __verdicts: unknown[] }).__verdicts = verdicts
    // And which messages to pages were answered, by type.
    const answered: string[] = []
    ;(globalThis as unknown as { __answered: string[] }).__answered = answered
    const send = chrome.tabs.sendMessage.bind(chrome.tabs) as (...args: unknown[]) => Promise<unknown>
    ;(chrome.tabs as unknown as { sendMessage: unknown }).sendMessage = (...args: unknown[]) => {
      const reply = send(...args)
      reply.then(() => answered.push(String((args[1] as { type?: string })?.type)), () => {})
      return reply
    }
    chrome.runtime.onMessage.addListener((m: { type?: string; token?: string; kind?: unknown; roles?: unknown; loginish?: unknown }, s) => {
      if (s.tab) seen.push(`${m?.type}@${s.frameId}:${s.url ? new URL(s.url).pathname : "?"}`)
      if (s.tab && s.url && m?.type === "db:page") verdicts.push({ type: m.type, frame: s.frameId, url: s.url.split("?")[0], kind: m.kind, roles: m.roles })
      // A page with no form settled: ask it what it shows, as the save check does, for whether it's still a sign-in step.
      if (s.tab?.id !== undefined && s.url && m?.type === "db:settled" && s.frameId === 0) {
        const url = s.url.split("?")[0]
        void send(s.tab.id, { type: "db:probe" }, { frameId: 0 }).then(
          (f) => verdicts.push({ type: "db:quiet", frame: 0, url, loginish: (f as { loginish?: unknown } | null)?.loginish === true }),
          () => {},
        )
      }
      if (m?.type === "db:menu-load" && m.token) tokens.push(m.token)
    })
  })
}

/** The one-time password the fake host's Acme login has. */
const TOTP_SECRET = "JBSWY3DPEHPK3PXP"
/** Whether `code` is the Acme login's one-time code: the fake host's fixed one. */
const isCode = (code: string) => code === "492039"

const runs = new Map<BrowserContext, Run>()

async function close(run: Run) {
  await run.context.close()
  await rm(run.dir, { recursive: true, force: true })
}

async function hostLog(run: Run): Promise<Array<Record<string, unknown>>> {
  const text = await readFile(run.log, "utf8").catch(() => "")
  return text
    .split("\n")
    .filter(Boolean)
    .map((l) => JSON.parse(l))
}

async function diagnose(run: Run, page: Page, what: string) {
  const seen = await run.worker.evaluate(() => (globalThis as unknown as { __seen: string[] }).__seen.splice(0)).catch(() => [])
  const host = (await hostLog(run)).map((r) => r.type).join(", ")
  const menu = extensionFrame(page, "menu.html")
  const foot = menu ? await footText(menu) : ""
  console.log(`  ${what}: at ${new URL(page.url()).pathname}, menu frame: ${menu ? `yes (${foot || "no footer"})` : "no"}\n    worker saw: ${seen.join(" ")}\n    host saw: ${host}`)
}

let failures = 0
let lastStep = "none yet"
function check(ok: boolean, what: string) {
  console.log(`${ok ? "ok  " : "FAIL"} ${what}`)
  lastStep = what
  if (!ok) failures++
  return ok
}

async function until<T>(what: string, fn: () => Promise<T | null | undefined | false> | T | null | undefined | false, timeout = 8000): Promise<T | null> {
  const start = Date.now()
  const end = start + timeout
  while (Date.now() < end) {
    const v = await fn()
    if (v) {
      // Cold starts on a loaded machine are slow; say so rather than hide it.
      if (Date.now() - start > 3000) console.log(`  slow: ${what} took ${Date.now() - start}ms`)
      return v
    }
    await Bun.sleep(100)
  }
  check(false, `timed out: ${what}`)
  return null
}

/** Like until, but not finding it in time is an answer, not a failure. */
async function soon<T>(fn: () => T | null | undefined | false, timeout: number): Promise<T | null> {
  const end = Date.now() + timeout
  while (Date.now() < end) {
    const v = fn()
    if (v) return v
    await Bun.sleep(100)
  }
  return null
}

const extensionFrame = (page: Page, file: string) => page.frames().find((f) => f.url().includes(`/${file}`)) ?? null

async function shot(page: Page, name: string, clip?: { x: number; y: number; width: number; height: number }) {
  if (!stills) return
  await page.screenshot({ path: join(stills, `${name}.png`), clip })
}

/** A still of the surface in `frame`, with room for its shadow, and (`include`) the field it belongs to. */
async function shotAround(page: Page, name: string, frame: Frame, include?: string) {
  if (!stills) return
  const box = await (await frame.frameElement().catch(() => null))?.boundingBox()
  if (!box) return
  let [x0, y0, x1, y1] = [box.x, box.y, box.x + box.width, box.y + box.height]
  const extra = include ? await page.locator(include).boundingBox().catch(() => null) : null
  if (extra) [x0, y0, x1, y1] = [Math.min(x0, extra.x), Math.min(y0, extra.y), Math.max(x1, extra.x + extra.width), Math.max(y1, extra.y + extra.height)]
  const view = page.viewportSize() ?? { width: 900, height: 640 }
  // The shadow reaches about 30px down and 20px to the sides.
  const clip = { x: Math.max(0, x0 - 40), y: Math.max(0, y0 - 32), right: Math.min(view.width, x1 + 40), bottom: Math.min(view.height, y1 + 56) }
  await page.screenshot({ path: join(stills, `${name}.png`), clip: { x: clip.x, y: clip.y, width: clip.right - clip.x, height: clip.bottom - clip.y } })
}

/** The popup page, pointed at a tab: tabs.query would otherwise find the popup's own tab. */
/** The toolbar popup's width (static/popup.css). */
const POPUP_WIDTH = 376

async function popup(run: Run, tabPrefix: string, name?: string): Promise<Page> {
  const page = await run.context.newPage()
  await page.bringToFront()
  await page.setViewportSize({ width: POPUP_WIDTH, height: 420 })
  // Point this tab at the fixture before the popup mounts. Running the popup
  // script twice would leave two listeners competing for the same header.
  const tab = await run.worker.evaluate(async (prefix) => {
    for (const t of await chrome.tabs.query({})) {
      const frame = t.id === undefined ? null : await chrome.webNavigation.getFrame({ tabId: t.id, frameId: 0 }).catch(() => null)
      if (frame?.url.startsWith(prefix)) return t
    }
  }, tabPrefix)
  await page.addInitScript((target) => {
    if (location.protocol === "chrome-extension:" && location.pathname === "/popup.html")
      chrome.tabs.query = (async () => target ? [target] : []) as typeof chrome.tabs.query
  }, tab)
  await page.goto(`chrome-extension://${ID}/popup.html`)
  // Attached, not shown: the locked panel hides its header.
  await page.waitForSelector(".top", { state: "attached" })
  await Bun.sleep(400)
  if (name) {
    const height = await page.evaluate(() => Math.ceil(document.body.getBoundingClientRect().height))
    await shot(page, name, { x: 0, y: 0, width: POPUP_WIDTH, height })
  }
  return page
}

/** The popup's rows for the page's logins, and their Fill when it's the primary button. */
const POPUP_TITLE = ".account-title"
const POPUP_FILL_PRIMARY = ".account button.primary"

/** The toolbar badge for the tab showing `prefix`. */
const badge = (run: Run, prefix = site) =>
  run.worker.evaluate(async (prefix) => {
    for (const t of await chrome.tabs.query({})) {
      const frame = t.id === undefined ? null : await chrome.webNavigation.getFrame({ tabId: t.id, frameId: 0 }).catch(() => null)
      if (frame?.url.startsWith(prefix)) return chrome.action.getBadgeText({ tabId: t.id })
    }
    return ""
  }, prefix)

/** Clears the badge, so the next offer is seen as new. The offer itself stays until replaced. */
const clearBadge = (run: Run) =>
  run.worker.evaluate(async () => {
    for (const t of await chrome.tabs.query({})) if (t.id !== undefined) await chrome.action.setBadgeText({ tabId: t.id, text: "" })
  })

/** An offer is waiting: the toolbar button has its badge. */
const offered = (run: Run, what = "an offer badges the toolbar button") => until(what, async () => (await badge(run)) === "1", 20_000)

/** What the page could have noticed: elements outside <body>, and losing focus. */
const probe = (page: Page) => page.evaluate(() => (window as unknown as { __probe: { added: string[]; blurs: number } }).__probe)

// ---- Scenarios ------------------------------------------------------------------

type Scheme = "light" | "dark"

async function fillAndTotp(scheme: Scheme) {
  const run = await launch({ scheme })
  const page = await run.context.newPage()
  try {
    await page.goto(`${site}/login`)
    await page.click("#email")
    const menu = await until("inline menu opens", async () => {
      const f = extensionFrame(page, "menu.html")
      return f && (await f.locator(".row").count()) > 0 ? f : null
    })
    if (menu) {
      check((await menu.locator(".row .title").allTextContents()).join(",") === "alex@acme.test,admin", "menu lists the site's logins by username")
      check(!!(await menu.locator(".row .sub").first().textContent())?.includes("Acme"), "menu rows retain the distinct title")
      const fonts = await menu.evaluate(async () => {
        await Promise.all([document.fonts.load('13px "Inter"'), document.fonts.load('12px "IBM Plex Mono"')]).catch(() => {})
        return [...document.fonts].map((f) => `${f.family}:${f.status}`).join(" ")
      })
      check(!fonts.includes("error") && fonts.includes("loaded"), `Inter and IBM Plex Mono load in the menu (${fonts})`)
      await Bun.sleep(500)
      await shotAround(page, `menu-${scheme}`, menu, "#email")
      // The frame is exactly the surface: no transparent strip of it over the page.
      const frameBox = await (await menu.frameElement()).boundingBox()
      const surfaceBox = await menu.evaluate(() => document.getElementById("surface")!.getBoundingClientRect().toJSON() as DOMRect)
      check(!!frameBox && Math.abs(frameBox.height - surfaceBox.height) < 1 && Math.abs(frameBox.width - surfaceBox.width) < 1, `the menu's frame is exactly its surface (${frameBox?.height} vs ${surfaceBox.height})`)
      await settled(menu)
      // Keyboard: ↓ moves into the menu, ↓↑ choose, ⏎ fills.
      await page.keyboard.press("ArrowDown")
      await page.keyboard.press("ArrowDown")
      await page.keyboard.press("ArrowUp")
      await Bun.sleep(150)
      await page.keyboard.press("Enter")
      await until("username and password fill", async () => (await page.inputValue("#password")) === "correct horse")
      check((await page.inputValue("#email")) === "alex@acme.test", "username filled")
      check((await page.inputValue("#password")) === "correct horse", "password filled")
      // The list tucked under the field as the row became a chip at its end, carrying the same identifier, with a green check; it goes by itself.
      const filled = await until("the chip gets its check", async () => (await menu.locator(".pill.ok:has(.pill-badge) .pill-label[data-text='alex@acme.test']").count().catch(() => 0)) > 0)
      check(!!filled, "the menu tucks into a chip named for the login, which gets a green check")
      check((await menu.locator(".pill .ring").count().catch(() => 1)) === 0, "a fast fill shows no waiting ring")
      await Bun.sleep(350)
      await shotAround(page, `surface-filled-${scheme}`, menu, "#email")
      check(!!(await until("the pill goes", () => !extensionFrame(page, "menu.html"), 5000)), "and goes by itself")
      await page.click("button[type=submit]")
      await page.waitForURL("**/mfa")
      const code = await until("one-time code fills on the next page", async () => isCode(await page.inputValue("#code")))
      check(!!code, "TOTP filled on the code page")
    }

    // Escape dismisses for that field; ↓ reopens.
    await page.goto(`${site}/login?next=home`)
    await page.click("#email")
    await until("menu reopens on a new page", () => extensionFrame(page, "menu.html"))
    await page.keyboard.press("Escape")
    await until("esc closes the menu", () => !extensionFrame(page, "menu.html"))
    await page.keyboard.press("ArrowDown")
    check(!!(await until("↓ reopens the menu", () => extensionFrame(page, "menu.html"))), "↓ reopens the menu")
    await page.keyboard.press("Escape")

    const requests = await hostLog(run)
    check(
      requests.every((r) => r.type === "hello" || r.origin === site),
      "every host request names the page's origin",
    )
    const fills = requests.filter((r) => r.type === "fill")
    check(JSON.stringify(fills.map((r) => r.want)) === JSON.stringify([["username", "password"], ["totp"]]), "fills ask only for the fields on each page")

    const p = await popup(run, site, `popup-ready-${scheme}`)
    check((await p.locator(POPUP_TITLE).allTextContents()).join(",") === "alex@acme.test,admin", "popup lists the site's logins")
    check(!(await p.locator("button", { hasText: /copy password/i }).count()), "popup offers no password copy")
    check((await p.locator(".top .pill").count()) === 0 && (await p.locator(".top button").count()) === 1, "unlocked, the header is the mark, the name and Settings")
    check(!((await p.locator("#app").textContent()) ?? "").includes("never copies"), "and nothing lectures about the clipboard")
    // The vault's card is there to copy from, under the logins, with no Fill: this page has no card fields.
    check((await p.locator(".site .section-head .label").allTextContents()).join(",") === "Logins,Cards,Addresses", "the vault's cards and addresses list under the logins")
    check((await p.locator(".card-row .copy-pill").allTextContents()).join(",") === "Number,Expiry,CVV" && (await p.locator(".card-row .btn").count()) === 0, "each with its copies, and no Fill where the page has no card fields")
  } catch (err) {
    check(false, `fill scenario threw: ${(err as Error).message.split("\n")[0]}`)
    await diagnose(run, page, "fill")
  } finally {
    await close(run)
  }
}

/** Clicks a field, closes the menu it opens, and types into it as a person would. */
async function type(run: Run, page: Page, selector: string, text: string) {
  await formFound(page)
  await page.click(selector)
  // The test site always has logins, so the username box's menu always
  // comes; wait for it rather than click where it's about to appear. A
  // password box opens none when the username typed names no saved login.
  const password = (await page.locator(selector).getAttribute("type")) === "password"
  const menu = password ? await soon(() => extensionFrame(page, "menu.html"), 1500) : await until(`menu opens on ${selector}`, () => extensionFrame(page, "menu.html"), 15_000)
  if (menu) {
    await page.keyboard.press("Escape")
    await until("esc closes the menu", () => !extensionFrame(page, "menu.html"))
  } else if (!password) await diagnose(run, page, `no menu on ${selector}`)
  await page.locator(selector).pressSequentially(text)
}

/** Signs in with what the user typed. */
async function signIn(run: Run, page: Page, path: string, username: string, password: string, how: "click" | "enter" = "click") {
  await page.goto(`${site}${path}`)
  await type(run, page, "#email", username)
  await type(run, page, "#password", password)
  if (how === "enter") await page.keyboard.press("Enter")
  else await page.click("button[type=submit]")
}

/** The offer waiting in the popup for the tab showing `prefix`, if any. */
async function offerIn(run: Run, name?: string) {
  const p = await popup(run, site, name)
  const title = p.locator(".offer h2")
  return { p, title: await title.textContent({ timeout: 3000 }).catch(() => null) }
}

async function savePrompt(scheme: Scheme) {
  const run = await launch({ scheme })
  const page = await run.context.newPage()
  try {
    // A form that posts and navigates, submitted with a click, to a page that shows the account.
    await signIn(run, page, "/outcome/login?to=/auth/complete", "new@acme.test", "a new password")
    await page.waitForURL("**/auth/complete")
    if (!(await offered(run))) await diagnose(run, page, "new login, click + navigation")
    else {
      // A confirmed sign-in shows the offer in the page too, as Deadbolt's
      // surface: one element in a closed shadow root holding an extension
      // frame, which the page can't look into.
      const surface = await until("the save offer shows in the page", () => extensionFrame(page, "menu.html"))
      // The host is a popover with a random custom-element name (see topLayer).
      const added = (await probe(page)).added
      check(added.length === 1 && /^[A-Z]{5}-[A-Z]{5}$/.test(added[0]), `only one element is added to the page for an offer (${JSON.stringify(added)})`)
      const sees = await page.evaluate(() => {
        const host = [...document.documentElement.children].find((el) => el.matches(":popover-open"))
        const frames: string[] = []
        for (let i = 0; i < window.frames.length; i++)
          try {
            frames.push(window.frames[i].document.body.innerText)
          } catch {
            frames.push("blocked")
          }
        return { shadow: host?.shadowRoot === null, inside: host?.innerHTML ?? null, frames }
      })
      check(!!surface && sees.shadow && sees.inside === "" && sees.frames.every((f) => f === "blocked"), `the page can't read the offer (${JSON.stringify(sees)})`)
      check(!((await surface?.content()) ?? "").includes("a new password"), "the surface never holds the password")
      check(!(await hostLog(run)).some((r) => r.type === "save"), "nothing saved before the click")
      const { p, title } = await offerIn(run, `offer-save-${scheme}`)
      check(title === "Save login for localhost?", `the popup asks to save (${title})`)
      check((await p.locator(POPUP_FILL_PRIMARY).count()) === 0, "with an offer showing, no Fill button is primary")
      await p.click(".offer button.primary")
      await until("save sent after the click", async () => (await hostLog(run)).some((r) => r.type === "save"))
      const save = (await hostLog(run)).find((r) => r.type === "save") as { entry?: Record<string, string>; origin?: string }
      check(save?.origin === site && save.entry?.username === "new@acme.test", "save carries the submitted login")
      check(save?.entry?.title === "Acme" && save.entry?.url === `${site}/outcome/login`, `save names it after the page (${save?.entry?.title}, ${save?.entry?.url})`)
      check(!!(await until("popup confirms", async () => ((await p.locator(".done").textContent().catch(() => "")) ?? "").includes("Saved"))), "the popup confirms the save")
      check(!!(await until("badge clears", async () => (await badge(run)) === "")), "and the badge clears")
      check(!!(await until("the surface closes", () => !extensionFrame(page, "menu.html"))), "and answering in the popup closes the offer in the page")
      await p.close()
    }

    // An existing username with a different password offers an update; Enter in the password field.
    await signIn(run, page, "/login?next=home", "admin", "changed it", "enter")
    await page.waitForURL("**/home")
    if (!(await offered(run, "an update badges the toolbar button"))) await diagnose(run, page, "update, Enter + navigation")
    else {
      const { p, title } = await offerIn(run, `offer-update-${scheme}`)
      check(title === "Update password for admin?", `Enter in the password field offers an update (${title})`)
      await p.click(".offer button:not(.primary)")
      check(!!(await until("not now removes the offer", async () => (await p.locator(".offer").count()) === 0)), "Not now removes the offer")
      check((await badge(run)) === "", "and the badge")
      check(!(await hostLog(run)).some((r) => r.type === "save" && (r.entry as { username?: string })?.username === "admin"), "and saves nothing")
      await p.close()
    }

    // A saved login signed in with the same password offers nothing.
    await signIn(run, page, "/login?next=home", "admin", "hunter2")
    await page.waitForURL("**/home")
    await Bun.sleep(4000)
    check((await badge(run)) === "", "no badge for an unchanged login")
    const { p, title } = await offerIn(run)
    check(title === null, "and no offer in the popup")
    await p.close()
  } catch (err) {
    check(false, `save scenario threw: ${(err as Error).message.split("\n")[0]}`)
    await diagnose(run, page, "save")
  } finally {
    await close(run)
  }
}

/** Clicks a new-password box and picks the generated password from the menu. */
async function generateIn(run: Run, page: Page, name?: string): Promise<string | null> {
  await formFound(page)
  await page.click("#new")
  const menu = await until("the menu offers a generated password", async () => {
    const f = extensionFrame(page, "menu.html")
    return f && (await f.locator("button.row .title").textContent().catch(() => "")) === "Generate and fill" ? f : null
  }, 15_000)
  if (!menu) {
    await diagnose(run, page, "no generator row")
    return null
  }
  await settled(menu)
  if (name) {
    const box = await (await menu.frameElement()).boundingBox()
    if (box) await shot(page, name, { x: box.x - 24, y: box.y - 64, width: box.width + 48, height: box.height + 88 })
  }
  await menu.locator("button.row").click()
  return until("both new-password boxes fill", async () => {
    const value = await page.inputValue("#new")
    return value && value === (await page.inputValue("#confirm")) ? value : null
  })
}

/** The generator: a sign-up fills every new-password box, nothing is saved before a successful submit, and the daemon's id stands in for the password. */
async function generator(scheme: Scheme) {
  const run = await launch({ scheme })
  const page = await run.context.newPage()
  try {
    await page.goto(`${site}/signup`)
    await type(run, page, "#email", "fresh@acme.test")
    const value = await generateIn(run, page, `generator-${scheme}`)
    check(!!value && value.length >= 12 && value.length <= 16 && /\d/.test(value) && /[A-Z]/.test(value), `the generated password keeps the field's rules (${value?.length} characters)`)
    const asked = (await hostLog(run)).find((r) => r.type === "generate")
    check(asked?.origin === site && asked.maxLength === 16 && asked.rules === "minlength: 12; required: digit; required: upper;", "the host is asked with the field's rules")
    check(!(await hostLog(run)).some((r) => r.type === "save" || r.type === "check"), "nothing is checked or saved before the submit")
    check(!!(await until("the daemon is told to keep it", async () => (await hostLog(run)).some((r) => r.type === "generate-keep" && r.origin === site))), "once it's in the page, the daemon is told to keep it")
    // The page names it by id once the keep's answer is back; a person takes longer than that to submit.
    await until("the page is told the kept id", () => run.worker.evaluate(() => (globalThis as unknown as { __answered: string[] }).__answered.includes("db:generated")))
    await page.click("button[type=submit]")
    await page.waitForURL("**/home")
    if (!(await offered(run, "a generated sign-up badges the toolbar button"))) await diagnose(run, page, "generated sign-up")
    else {
      const checked = (await hostLog(run)).find((r) => r.type === "check")
      check(typeof checked?.generated === "string" && !("password" in (checked ?? {})), "the check names the generated password by id, not the password")
      const { p, title } = await offerIn(run, `offer-generated-${scheme}`)
      check(title === "Save login for localhost?", `the popup offers to save the new account (${title})`)
      check((await p.locator("button.primary").count()) === 1 && (await p.locator(".offer button.primary").count()) === 1, "with an offer showing, its Save is the only primary button")
      await p.click(".offer button.primary")
      const save = (await until("save sent after the click", async () => (await hostLog(run)).find((r) => r.type === "save"))) as { entry?: Record<string, string> } | null
      check(save?.entry?.username === "fresh@acme.test" && typeof save.entry.generated === "string" && !("password" in save.entry), "the save names the generated password by id")
      await p.close()
    }

    // A sign-up whose form posts back offers nothing.
    await clearBadge(run)
    await page.goto(`${site}/signup/fails`)
    await type(run, page, "#email", "taken@acme.test")
    if (await generateIn(run, page)) {
      await page.click("button[type=submit]")
      await Bun.sleep(6000)
      await page.click("#home")
      await page.waitForURL("**/home")
      await Bun.sleep(5000)
      check((await badge(run)) === "", "a generated sign-up that posts back offers nothing")
    }

    // Changing a password with no username: the login whose password is the current one.
    await clearBadge(run)
    await page.goto(`${site}/account/password`)
    await type(run, page, "#current", "hunter2")
    if (await generateIn(run, page)) {
      await page.click("button[type=submit]")
      await page.waitForURL("**/home")
      if (await offered(run, "a changed password badges the toolbar button")) {
        const { p, title } = await offerIn(run)
        check(title === "Update password for admin?", `the login with the current password is offered the update (${title})`)
        await p.close()
      } else await diagnose(run, page, "change password")
    }

    // A pattern the subset reads: its characters and lengths go to the host, and the password keeps to them.
    await page.goto(`${site}/signup/pattern`)
    const fitted = await generateIn(run, page)
    const shaped = (await hostLog(run)).filter((r) => r.type === "generate").at(-1)
    check(!!fitted && /^[a-z0-9]{16,24}$/.test(fitted), "a password for [a-z0-9]{16,24} fits it")
    check(shaped?.allowed === "0123456789abcdefghijklmnopqrstuvwxyz" && shaped.minLength === 16 && shaped.maxLength === 24, `the host is asked for the pattern's characters and lengths (${JSON.stringify(shaped)})`)

    // No generator row for a field that allows only weak passwords, or a pattern outside the subset.
    for (const [path, why] of [["weak", "a six-digit PIN is all the field takes"], ["lookahead", "the pattern has a lookahead"]]) {
      const before = (await hostLog(run)).length
      await page.goto(`${site}/signup/${path}`)
      await formFound(page)
      await page.click("#new")
      await Bun.sleep(2000)
      const asked = (await hostLog(run)).slice(before).map((r) => r.type)
      check(!extensionFrame(page, "menu.html") && !asked.includes("generate"), `no generator row when ${why} (${asked.join(", ")})`)
      if (path === "weak") check(asked.includes("generate-check"), "the daemon is asked how strong a password the field allows")
      else check(!asked.includes("generate-check"), "a pattern outside the subset isn't sent anywhere")
    }

    // A sign-in's password box offers no generator.
    await page.goto(`${site}/login?next=home`)
    await menuOn(page, "#password")
    check((await extensionFrame(page, "menu.html")?.locator("button.row .title").first().textContent()) === "alex@acme.test", "a sign-in's password box lists logins, not a generated password")
  } catch (err) {
    check(false, `generator scenario threw: ${(err as Error).message.split("\n")[0]}`)
    await diagnose(run, page, "generator")
  } finally {
    await close(run)
  }
}

/** Other sign-in shapes that must still count, and a page that must not. */
async function signInShapes() {
  const run = await launch()
  const page = await run.context.newPage()
  try {
    // Button click, fetch, and a client-side route change: no navigation.
    await signIn(run, page, "/app/login", "spa@acme.test", "spa password")
    await page.waitForURL("**/app/dashboard")
    if (!check(!!(await offered(run)), "SPA sign-in (fetch + route change) offers a save")) await diagnose(run, page, "SPA")
    await clearBadge(run)

    // Playwright's fill (focus plus inserted text, no clicks) still counts as typing.
    const checksBefore = (await hostLog(run)).filter((r) => r.type === "check").length
    await page.goto(`${site}/login?next=home`)
    await page.fill("#email", "filled@acme.test")
    await page.fill("#password", "filled in")
    await page.click("button[type=submit]")
    await page.waitForURL("**/home")
    if (!check(!!(await offered(run)), "a form filled without clicks offers a save")) await diagnose(run, page, "page.fill")
    await clearBadge(run)
    check((await hostLog(run)).filter((r) => r.type === "check").length === checksBefore + 1, "with one check")

    // Email first, password on the next page.
    await page.goto(`${site}/signin`)
    await type(run, page, "#email", "two@acme.test")
    await page.click("button[type=submit]")
    await page.waitForURL("**/signin/password")
    await type(run, page, "#password", "two step")
    await page.click("button[type=submit]")
    await page.waitForURL("**/home")
    if (!check(!!(await offered(run)), "email-first sign-in offers a save")) await diagnose(run, page, "email-first")
    await clearBadge(run)
    const checks = (await hostLog(run)).filter((r) => r.type === "check")
    check(checks.some((r) => r.username === "two@acme.test" && r.password === "two step"), "email-first check pairs the username from step one")

    // A div "button" whose click submits by script: the user's click still captures, and the save is offered.
    await newTurn(run)
    await page.goto(`${site}/flow/divbutton`)
    await type(run, page, "#email", "div@acme.test")
    await type(run, page, "#password", "div password")
    await page.click("#lets-go")
    await page.waitForURL("**/auth/complete")
    if (!check(!!(await offered(run)), "a form submitted by script after a click on a div button offers a save")) await diagnose(run, page, "div button")
    check((await hostLog(run)).some((r) => r.type === "check" && r.username === "div@acme.test"), "with the login typed")
    await clearBadge(run)

    // A page script that sets a password and submits gets no check.
    const before = (await hostLog(run)).filter((r) => r.type === "check").length
    await page.goto(`${site}/sneaky`)
    await page.click("h1")
    await page.evaluate(() => (window as unknown as { guess: () => void }).guess())
    await page.waitForURL("**/home")
    await Bun.sleep(4000)
    check((await hostLog(run)).filter((r) => r.type === "check").length === before, "a page-set password is never checked")
    check((await badge(run)) === "", "and offers nothing")
  } catch (err) {
    check(false, `sign-in shapes threw: ${(err as Error).message.split("\n")[0]}`)
    await diagnose(run, page, "shapes")
  } finally {
    await close(run)
  }
}

/** The first thing in a fresh profile: a form filled without clicks, then submitted. */
async function coldSave() {
  const run = await launch()
  const page = await run.context.newPage()
  try {
    await page.goto(`${site}/login?next=home`)
    await page.fill("#email", "cold@acme.test")
    await page.fill("#password", "cold start")
    await page.click("button[type=submit]")
    await page.waitForURL("**/home")
    if (!check(!!(await offered(run)), "a sign-in straight after the browser starts offers a save")) await diagnose(run, page, "cold")
  } catch (err) {
    check(false, `cold save threw: ${(err as Error).message.split("\n")[0]}`)
    await diagnose(run, page, "cold")
  } finally {
    await close(run)
  }
}

/** The save offer's surface in `page`, once it shows its offer. */
const saveSurface = (page: Page, what = "the save offer shows in the page", timeout = 20_000) =>
  until(what, async () => {
    const f = extensionFrame(page, "menu.html")
    return f && (await f.locator(".offer").count().catch(() => 0)) > 0 ? f : null
  }, timeout)

/** Where a surface's frame is on the page. */
const frameBox = async (f: Frame) => (await (await f.frameElement()).boundingBox()) ?? { x: 0, y: 0, width: 0, height: 0 }

/** A new turn for the site, so the next confirmed sign-in may show its offer again. */
const newTurn = (run: Run) => run.worker.evaluate(() => chrome.storage.session.remove("opened:localhost"))


/** The save offer in the page after a confirmed sign-in: Save, Not now, its time running out, and none for a likely one. */
async function savedInPage(scheme: Scheme) {
  const run = await launch({ scheme })
  const page = await run.context.newPage()
  try {
    await signIn(run, page, "/outcome/login?to=/auth/complete", "surface@acme.test", "surface password")
    let surface = await saveSurface(page)
    if (!surface) return void (await diagnose(run, page, "surface"))
    check(((await surface.locator(".offer-title").textContent()) ?? "") === "Save login?", "the surface asks to save")
    check(await surface.locator(".offer-user").textContent() === "surface@acme.test" && await surface.locator(".band .site").textContent() === "localhost", "the account is in the tray and the site in the band")
    await Bun.sleep(500)
    const target = surface.locator(".offer-row .btn.primary")
    const compact = await target.boundingBox()
    check((await frameBox(surface)).height === 85 && await surface.locator(".offer-row").evaluate(el => {
      const row = el.getBoundingClientRect()
      return row.bottom <= innerHeight && row.top === 31 && el.querySelector(".avatar")?.clientWidth === 28
    }), "one complete picker row fits in the compact save tray")
    await shotAround(page, `surface-compact-${scheme}`, surface)
    await surface.locator(".offer-row").hover()
    check(!!(await until("it opens on approach", async () => (await frameBox(surface!)).height > 90)), "it opens on approach")
    await settled(surface)
    await shotAround(page, `surface-expanded-${scheme}`, surface)
    const expanded = await target.boundingBox()
    check(!!compact && !!expanded && compact.x === expanded.x && compact.y === expanded.y, "expansion leaves the Save target in place")
    await target.click()
    await until("Save in the page saves", async () => (await hostLog(run)).some((r) => r.type === "save" && (r.entry as { username?: string })?.username === "surface@acme.test"))
    check(!!(await until("Saved lands with a check", async () => (await surface!.locator(".pill.ok .offer-tile .pill-badge svg").count().catch(() => 0)) === 1)), "the Saved pill checks the keyhole tile")
    await Bun.sleep(300)
    await shotAround(page, `surface-saved-${scheme}`, surface)
    check(!!(await until("the pill goes", () => !extensionFrame(page, "menu.html"), 5000)), "and fades out in place")
    check(!!(await until("badge clears", async () => (await badge(run)) === "")), "and the badge clears")

    // Not now puts the surface away; the toolbar keeps the offer.
    await newTurn(run)
    await signIn(run, page, "/outcome/login?to=/auth/complete", "later@acme.test", "later password")
    surface = await saveSurface(page)
    if (surface) {
      await Bun.sleep(500)
      // The pointer still rests where the last offer's row was, and this one
      // came in under it: that's no approach (see menu/offer.ts real). Away, then back.
      await page.mouse.move(40, 400)
      await surface.locator(".offer-row").hover()
      await until("it opens on approach", async () => (await frameBox(surface!)).height > 90)
      await settled(surface)
      await surface.locator(".offer-actions .btn").click()
      check(!!(await until("Not now puts the surface away", () => !extensionFrame(page, "menu.html"), 5000)), "Not now puts the surface away")
      check((await badge(run)) === "1", "and the toolbar keeps the offer")
      const { p, title } = await offerIn(run)
      check(title === "Save login for localhost?", `which the popup still shows (${title})`)
      await p.close()
    }

    // An update, left alone: its time runs out and the offer waits in the toolbar.
    await newTurn(run)
    await signIn(run, page, "/outcome/login?to=/auth/complete", "admin", "changed again")
    surface = await saveSurface(page)
    if (surface) {
      check(((await surface.locator(".offer-title").textContent()) ?? "") === "Update password?" && ((await surface.locator(".offer-user").textContent()) ?? "").startsWith("admin"), "a changed password asks to update, for its username")
      await Bun.sleep(500)
      await shotAround(page, `surface-update-${scheme}`, surface)
      check(!!(await until("its time runs out: a dot in the corner", async () => (await frameBox(surface!)).width <= 30, 16_000)), "when its time runs out it shrinks to a dot in the corner")
      await Bun.sleep(400)
      await shotAround(page, `surface-dot-${scheme}`, surface)
      check((await badge(run)) === "1", "and the toolbar keeps the offer")
    }

    // A likely sign-in only badges: nothing in the page.
    await newTurn(run)
    await clearBadge(run)
    await signIn(run, page, "/login?next=home", "likely@acme.test", "likely password")
    await page.waitForURL("**/home")
    check(!!(await offered(run)), "a likely sign-in badges")
    await Bun.sleep(1000)
    check(!extensionFrame(page, "menu.html"), "and shows nothing in the page")
  } catch (err) {
    check(false, `save in page threw: ${(err as Error).message.split("\n")[0]}`)
    await diagnose(run, page, "save in page")
  } finally {
    await close(run)
  }
}

/**
 * A short recording for `--video` at one device pixel per CSS pixel: the
 * menu, a fill, a sign-in and the save offer in the page. Also writes 30 fps
 * frame strips of the pick folding into the pill and of Save folding into
 * the saved pill (strip-fill.png, strip-save.png).
 */
async function film() {
  if (!video) return void console.log("  (needs --video <dir>)")
  const run = await launch({ record: video, scale: 1 })
  const page = await run.context.newPage()
  const t0 = Date.now()
  const marks: Record<string, { at: number; clip: { x: number; y: number; width: number; height: number } }> = {}
  const around = (b: { x: number; y: number; width: number; height: number }, w: number, hgt: number) => ({
    x: Math.max(0, Math.round(b.x + b.width / 2 - w / 2)),
    y: Math.max(0, Math.round(b.y + b.height / 2 - hgt / 2)),
    width: w,
    height: hgt,
  })
  try {
    await page.goto(`${site}/outcome/login?to=/auth/complete`)
    await Bun.sleep(600)
    const menu = await menuOn(page)
    if (!menu) return void (await diagnose(run, page, "film menu"))
    for (const key of ["ArrowDown", "ArrowDown", "ArrowUp"]) {
      await page.keyboard.press(key)
      await Bun.sleep(450)
    }
    const field = await page.locator("#email").boundingBox()
    marks.fill = { at: (Date.now() - t0) / 1000, clip: around(field ?? { x: 270, y: 150, width: 360, height: 38 }, 420, 240) }
    await page.keyboard.press("Enter")
    await until("the pill says Filled", async () => (await menu.locator(".pill.ok").count().catch(() => 0)) > 0)
    await until("the pill goes", () => !extensionFrame(page, "menu.html"), 5000)
    await Bun.sleep(400)
    await page.click("#password")
    await until("menu on the password", () => extensionFrame(page, "menu.html"))
    await page.keyboard.press("Escape")
    await page.keyboard.press("ControlOrMeta+a")
    await page.locator("#password").pressSequentially("a fresh horse", { delay: 45 })
    await Bun.sleep(300)
    await page.click("button[type=submit]")
    const surface = await saveSurface(page)
    if (!surface) return void (await diagnose(run, page, "film surface"))
    await settled(surface)
    await Bun.sleep(600)
    marks.save = { at: (Date.now() - t0) / 1000, clip: { x: 900 - 400, y: 0, width: 400, height: 200 } }
    await surface.locator(".offer-row .btn.primary").click()
    await until("the pill goes", () => !extensionFrame(page, "menu.html"), 6000)
    await Bun.sleep(800)
    check(true, "recorded the surface")
  } catch (err) {
    check(false, `film threw: ${(err as Error).message.split("\n")[0]}`)
  } finally {
    const recording = await page.video()?.path().catch(() => null)
    const blank = await Promise.all(run.context.pages().filter((p) => p !== page).map((p) => p.video()?.path().catch(() => null)))
    await close(run)
    const out = join(video, "deadbolt-surface.webm")
    if (recording) await rename(recording, out).catch((err) => check(false, `couldn't keep the recording: ${err}`))
    for (const path of blank) if (path) await rm(path, { force: true })
    console.log(`  video: ${out}`)
    // The fold starts once the pick passes its checks, about 0.4 s after the press.
    for (const [name, mark] of Object.entries(marks)) {
      const { x, y, width, height } = mark.clip
      const strip = join(video, `strip-${name}.png`)
      // The pick's fold takes 0.8 s; Save holds "Saving…" in the button first, so its strip runs 1.8 s.
      const [length, tile] = name === "save" ? ["1.8", "9x6"] : ["0.8", "6x4"]
      const ffmpeg = Bun.spawnSync(["ffmpeg", "-v", "error", "-y", "-ss", String(mark.at + 0.3), "-t", length, "-i", out, "-vf", `fps=30,crop=${width}:${height}:${x}:${y},tile=${tile}`, "-frames:v", "1", strip])
      check(ffmpeg.exitCode === 0, `wrote ${strip}${ffmpeg.exitCode ? `: ${ffmpeg.stderr.toString().trim()}` : ""}`)
    }
  }
}

/** Counts the popup opening by itself, without opening it. */
const countOpens = (run: Run) =>
  run.worker.evaluate(() => {
    const g = globalThis as unknown as { __opens: number }
    g.__opens = 0
    ;(chrome.action as unknown as { openPopup: () => Promise<void> }).openPopup = async () => void g.__opens++
  })
const opens = (run: Run) => run.worker.evaluate(() => (globalThis as unknown as { __opens: number }).__opens)
const checksFor = async (run: Run, username: string) => (await hostLog(run)).filter((r) => r.type === "check" && r.username === username).length

/** Whether a sign-in worked, judged from the page it lands on. */
async function signInOutcomes() {
  const run = await launch()
  const page = await run.context.newPage()
  try {
    await countOpens(run)

    // A wrong password: the site answers with an error and no form, on a page that isn't a sign-in URL.
    await signIn(run, page, "/outcome/login?to=/", "wrong@acme.test", "a wrong guess")
    await page.waitForSelector("[role=alert]")
    await Bun.sleep(9000)
    check((await checksFor(run, "wrong@acme.test")) === 0, "a failed sign-in is never checked")
    check((await badge(run)) === "", "and offers nothing")

    // Signed in, but the page shows neither the account nor Sign out: badge only.
    await signIn(run, page, "/login?next=home", "likely@acme.test", "likely password")
    await page.waitForURL("**/home")
    if (!check(!!(await offered(run)), "a sign-in without evidence still badges")) await diagnose(run, page, "likely")
    check((await opens(run)) === 0 && !extensionFrame(page, "menu.html"), "but neither opens the popup nor shows anything in the page")
    await clearBadge(run)

    // A bot check after the submit, then the signed-in page. Long enough on
    // the check for a page without evidence to have been offered by now.
    await signIn(run, page, "/outcome/login?to=/outcome/wait", "captcha@acme.test", "captcha password")
    await page.waitForURL("**/outcome/wait")
    await Bun.sleep(8000)
    check((await checksFor(run, "captcha@acme.test")) === 0 && (await badge(run)) === "", "a challenge page offers nothing yet")
    await page.waitForURL("**/outcome/welcome**", { timeout: 15_000 })
    if (!check(!!(await offered(run)), "the page after the challenge offers a save")) await diagnose(run, page, "challenge")
    check((await checksFor(run, "captcha@acme.test")) === 1, "with one check")
    check(!!(await saveSurface(page, "the offer shows in the page")), "and, showing the account, shows the offer in the page")
    check((await opens(run)) === 0, "instead of opening the popup")
    await clearBadge(run)

    // Signed in on a sign-in looking URL that shows the account. A fresh turn for the popup.
    await run.worker.evaluate(() => chrome.storage.session.remove("opened:localhost"))
    await signIn(run, page, "/outcome/login?to=/auth/complete", "complete@acme.test", "complete password")
    await page.waitForURL("**/auth/complete")
    if (!check(!!(await offered(run)), "a sign-in landing on /auth/complete with the account shown offers a save")) await diagnose(run, page, "auth/complete")
    check(!!(await saveSurface(page, "the offer shows in the page")), "and shows the offer in the page")
    const { p, title } = await offerIn(run)
    check(title === "Save login for localhost?", `the popup asks to save (${title})`)
    await p.close()
  } catch (err) {
    check(false, `sign-in outcomes threw: ${(err as Error).message.split("\n")[0]}`)
    await diagnose(run, page, "outcomes")
  } finally {
    await close(run)
  }
}

async function rateLimited() {
  const run = await launch({ rateLimit: "fill,generate-keep" })
  const page = await run.context.newPage()
  try {
    await page.goto(`${site}/login`)
    const p = await popup(run, site)
    await p.locator("button", { hasText: "Fill" }).first().click()
    const message = await until("rate-limited fill says so", async () => {
      const text = (await p.locator("body").textContent()) ?? ""
      return text.includes("Try again in a moment") ? text : null
    })
    check(!!message && message.includes("Filling too quickly"), "a rate-limited fill says to try again")
    check((await page.inputValue("#password")) === "", "and fills nothing")
    await p.close()

    // The daemon doesn't keep a generated password: the page never names its
    // id, and a sign-up that goes through is offered with it as typed.
    await page.goto(`${site}/signup`)
    await type(run, page, "#email", "unkept@acme.test")
    const value = await generateIn(run, page)
    if (value) {
      await page.click("button[type=submit]")
      await page.waitForURL("**/home")
      if (await offered(run, "a sign-up with an unkept generated password badges the toolbar button")) {
        const checked = (await hostLog(run)).find((r) => r.type === "check")
        check(checked?.password === value && !("generated" in checked), "its check sends the password as typed, not an id the daemon can't resolve")
        const offer = await offerIn(run)
        check(offer.title === "Save login for localhost?", `the popup offers to save it (${offer.title})`)
        await offer.p.click(".offer button.primary")
        const save = (await until("save sent after the click", async () => (await hostLog(run)).find((r) => r.type === "save"))) as { entry?: Record<string, string> } | null
        check(save?.entry?.username === "unkept@acme.test" && save.entry.password === value, "and saves that password")
        await offer.p.close()
      } else await diagnose(run, page, "unkept generated sign-up")
    }
  } catch (err) {
    check(false, `rate limit threw: ${(err as Error).message.split("\n")[0]}`)
  } finally {
    await close(run)
  }
}

async function locked(scheme: Scheme) {
  const run = await launch({ status: "locked", scheme })
  const page = await run.context.newPage()
  try {
    await page.goto(`${site}/login`)
    await page.click("#email")
    const menu = await until("locked menu", async () => {
      const f: Frame | null = extensionFrame(page, "menu.html")
      return f && (await f.locator(".notice").count()) > 0 ? f : null
    })
    if (menu) {
      check(((await menu.locator(".title").textContent()) ?? "").includes("locked"), "menu says Deadbolt is locked")
      await Bun.sleep(400)
      await shotAround(page, `menu-locked-${scheme}`, menu, "#email")
    }
    const p = await popup(run, site, `popup-locked-${scheme}`)
    check(((await p.locator("h2").textContent()) ?? "") === "Deadbolt is locked", "popup says Deadbolt is locked")
    check(!(await p.locator("input[type=password]").count()), "popup never asks for the passphrase")
  } catch (err) {
    check(false, `locked threw: ${(err as Error).message.split("\n")[0]}`)
  } finally {
    await close(run)
  }
}

async function notInstalled(scheme: Scheme) {
  const run = await launch({ host: false, scheme })
  try {
    const page = await run.context.newPage()
    await page.goto(`${site}/login`)
    const p = await popup(run, site, `popup-not-installed-${scheme}`)
    check(((await p.locator(".command code").textContent()) ?? "") === "deadbolt browser install", "popup shows the install command")
  } catch (err) {
    check(false, `not installed threw: ${(err as Error).message.split("\n")[0]}`)
  } finally {
    await close(run)
  }
}

/** Clicks a field and waits for the menu to list logins. */
/**
 * The menu opens only right after a click; on a loaded machine the click can
 * beat the content script finding the form, so wait for it first.
 */
async function formFound(page: Page) {
  const run = runs.get(page.context())
  const path = new URL(page.url()).pathname
  if (run) await until(`the form on ${path} is found`, () => run.worker.evaluate((p) => (globalThis as unknown as { __seen: string[] }).__seen.some((s) => s.startsWith("db:page@0:") && s.endsWith(p)), path), 15_000)
}

async function menuOn(page: Page, selector = "#email", timeout = 15_000) {
  await formFound(page)
  await page.click(selector)
  const menu = await until(`menu lists logins on ${new URL(page.url()).pathname}`, async () => {
    const f = extensionFrame(page, "menu.html")
    return f && (await f.locator("button.row").count()) > 0 ? f : null
  }, timeout)
  if (menu) await settled(menu)
  return menu
}

/**
 * The menu takes a pick only once it has sat still and visible for half a
 * second, and it grows when its fonts load: wait until its frame stops
 * moving, then that half second and a little.
 */
async function settled(menu: Frame) {
  const frame = await menu.frameElement().catch(() => null)
  const start = Date.now()
  let last = ""
  let still = Date.now()
  while (frame && Date.now() - start < 8000 && Date.now() - still < 300) {
    const box = JSON.stringify(await frame.boundingBox().catch(() => null))
    if (box !== last) [last, still] = [box, Date.now()]
    await Bun.sleep(50)
  }
  await Bun.sleep(700)
}

const fillCount = async (run: Run) => (await hostLog(run)).filter((r) => r.type === "fill").length
const footText = async (menu: Frame) => ((await menu.locator("#foot").textContent().catch(() => "")) ?? "").trim()

/**
 * What a hostile page can try against filling, in a real browser with real
 * layout: hidden and covered fields, a hidden frame, an opaque origin, a stolen
 * menu token, a swapped form, a swapped value, navigating mid-fill and the
 * back/forward cache.
 */
async function securityPage() {
  const run = await launch()
  const page = await run.context.newPage()
  try {
    // Hidden fields never get a secret, however they're hidden, even when it
    // happens only as Deadbolt focuses them.
    for (const name of Object.keys(HIDDEN)) {
      await page.goto(`${site}/hidden/${name}`)
      const menu = await menuOn(page)
      if (!menu) {
        await diagnose(run, page, `hidden/${name}`)
        continue
      }
      await menu.locator("button.row").first().click()
      await Bun.sleep(1500)
      const password = await page.inputValue("#password")
      if (name === "visible" || name === "ring-room" || name === "escaped-row" || name === "outline" || name === "dark-reader" || name === "shadow-owl" || name === "edge-glow" || name === "clipped-svg-icon-filter" || name === "empty-canvas-overlay") check(password === "correct horse", `a visible password field fills (${name})`)
      else check(password === "", `a password field hidden by ${name} stays empty (${JSON.stringify(password)})`)
    }

    // An opaque-origin page gets no menu and no fill from the popup.
    await page.goto(`${site}/sandboxed`)
    check(await page.evaluate(() => origin === "null"), "the sandboxed page has an opaque origin")
    await page.click("#email")
    await Bun.sleep(1500)
    check(!extensionFrame(page, "menu.html"), "an opaque-origin page gets no menu")
    {
      const before = await fillCount(run)
      const p = await popup(run, site)
      const fill = p.locator("button", { hasText: "Fill" }).first()
      if (await fill.count()) {
        await fill.click()
        await Bun.sleep(800)
      }
      check((await page.inputValue("#password")) === "" && (await fillCount(run)) === before, "nor a fill from the popup")
      await p.close()
    }

    // A same-site login page in a frame: the menu opens in the top page (see
    // frameLogins), never inside the frame, and the popup fills it only if
    // the user can see it through every frame above.
    for (const how of Object.keys(FRAMED)) {
      await run.worker.evaluate(() => void (globalThis as unknown as { __seen: string[] }).__seen.splice(0))
      await page.goto(`${site}/framed/${how}`)
      let inner = await until(`the framed login page loads (${how})`, () => page.frames().find((f) => f.url().includes("/login?next=home")) ?? null)
      if (!inner) {
        await diagnose(run, page, `framed/${how}`)
        continue
      }
      await until("the frame's form is found", () => run.worker.evaluate(() => (globalThis as unknown as { __seen: string[] }).__seen.some((s) => /^db:page@[1-9]/.test(s) && s.endsWith("/login"))), 15_000)
      if (how === "visible") {
        await inner.click("#email")
        const menu = await until("a same-site frame's field opens the menu", () => extensionFrame(page, "menu.html"), 15_000)
        check(!!menu && menu.parentFrame() === page.mainFrame(), "a same-site frame's field opens the menu in the top page, not in the frame")
        // Esc in the frame's field closes it, before the popup's turn.
        await page.keyboard.press("Escape")
        check(!!(await until("esc in the frame closes the menu", () => !extensionFrame(page, "menu.html"), 5000)), "esc in the frame's field closes the menu")
      } else if (how !== "nested") {
        // Every other way of making the frame hard to see: no menu, or one
        // whose pick fills nothing and never asks the host.
        const before = await fillCount(run)
        await inner.click("#email", { force: true, timeout: 3000 }).catch(() => {})
        let menu: Frame | null = null
        for (let i = 0; i < 25 && !menu; i++) {
          const f = extensionFrame(page, "menu.html")
          if (f && (await f.locator("button.row").count().catch(() => 0)) > 0) menu = f
          else await Bun.sleep(100)
        }
        if (menu) {
          await settled(menu)
          await menu.locator("button.row", { hasText: "alex@acme.test" }).click({ timeout: 3000 }).catch(() => {})
          await until(`the pick on a frame made ${how} answers`, async () => !extensionFrame(page, "menu.html") || (await menu!.locator(".pill.failed").count().catch(() => 0)) > 0, 8000)
        }
        const values = [await inner.inputValue("#email"), await inner.inputValue("#password")]
        check(values.every((v) => v === "") && (await fillCount(run)) === before, `a frame made ${how} gets ${menu ? "a menu whose pick fills nothing and doesn't ask the host" : "no menu"} (${JSON.stringify(values)})`)
        // A failed pick now stays visible until the user dismisses it.
        if (menu && await menu.locator(".pill.failed").count().catch(() => 0)) {
          const dismiss = menu.getByRole("button", { name: /Dismiss$/ })
          await dismiss.click()
        }
        await until("the menu goes before the popup's turn", () => !extensionFrame(page, "menu.html"), 8000)
      }
      // Focusing its email box enabled the password box: the popup's run starts from a fresh page.
      if (how === "enabled-on-focus") {
        await run.worker.evaluate(() => void (globalThis as unknown as { __seen: string[] }).__seen.splice(0))
        await page.goto(`${site}/framed/${how}`)
        inner = await until(`the framed login page loads again (${how})`, () => page.frames().find((f) => f.url().includes("/login?next=home")) ?? null)
        if (!inner) continue
        await until("the frame's form is found again", () => run.worker.evaluate(() => (globalThis as unknown as { __seen: string[] }).__seen.some((s) => /^db:page@[1-9]/.test(s) && s.endsWith("/login"))), 15_000)
      }
      const before = await fillCount(run)
      const p = await popup(run, `${site}/framed/${how}`)
      const fill = p.locator("button", { hasText: "Fill" }).first()
      let said = ""
      if (await until("the popup lists logins", async () => (await fill.count()) > 0)) {
        await fill.click()
        await until("the popup answers", async () => p.isClosed() || (await p.locator("#error").isVisible().catch(() => false)))
        said = p.isClosed() ? "" : ((await p.locator("#error").textContent().catch(() => "")) ?? "")
      }
      const password = await inner.inputValue("#password")
      if (how === "enabled-on-focus") {
        const last = (await hostLog(run)).filter((r) => r.type === "fill").at(-1)
        check(
          password === "" && (await inner.inputValue("#email")) === "alex@acme.test" && JSON.stringify(last?.want) === JSON.stringify(["username"]),
          `the popup fills only the frame's fields that showed when checked, not a covered password the page enabled as it filled (${JSON.stringify(password)}, asked for ${JSON.stringify(last?.want)}${said ? `: ${said}` : ""})`,
        )
      } else if (how === "visible" || how === "nested") check(password === "correct horse", `the popup fills a same-site frame the user can see (${how}${said ? `: ${said}` : ""})`)
      else check(password === "" && (await fillCount(run)) === before, `the popup doesn't fill a frame made ${how} (${said || "no message"})`)
      if (!p.isClosed()) await p.close()
    }

    // The top page's form going away (here, swapped for a frame's without a
    // navigation) leaves the popup free to fill the frame's.
    {
      const seen = () => run.worker.evaluate(() => (globalThis as unknown as { __seen: string[] }).__seen)
      await run.worker.evaluate(() => void (globalThis as unknown as { __seen: string[] }).__seen.splice(0))
      await page.goto(`${site}/spa`)
      await until("the top form is found", async () => (await seen()).some((s) => s.startsWith("db:page@0")), 15_000)
      await page.evaluate(() => (window as unknown as { swap: () => void }).swap())
      const inner = await until("the swapped-in frame loads", () => page.frames().find((f) => f.url().includes("/login?next=home")) ?? null)
      await until("the frame's form is found", async () => (await seen()).some((s) => /^db:page@[1-9]/.test(s) && s.endsWith("/login")), 15_000)
      const p = await popup(run, `${site}/spa`)
      const fill = p.locator("button", { hasText: "Fill" }).first()
      let said = ""
      if (await until("the popup lists logins", async () => (await fill.count()) > 0)) {
        await fill.click()
        await until("the popup answers", async () => p.isClosed() || (await p.locator("#error").isVisible().catch(() => false)))
        said = p.isClosed() ? "" : ((await p.locator("#error").textContent().catch(() => "")) ?? "")
      }
      check((await inner?.inputValue("#password")) === "correct horse", `the popup fills a frame that replaced the top page's form (${said || "no message"})`)
      if (!p.isClosed()) await p.close()
    }

    // A menu token used from anywhere but the menu Deadbolt opened gets nothing.
    await page.goto(`${site}/login?next=home`)
    const menu = await menuOn(page)
    const token = await run.worker.evaluate(() => (globalThis as unknown as { __tokens: string[] }).__tokens.at(-1))
    if (menu && token) {
      // A same-site page in another tab with the stolen token, handing it to a menu frame of its own.
      const menuUrl = await run.worker.evaluate(() => chrome.runtime.getURL("menu.html"))
      const other = await run.context.newPage()
      await other.goto(`${site}/home`)
      await other.evaluate(
        ([src, token]) =>
          new Promise<void>((resolve) => {
            const f = document.createElement("iframe")
            f.src = src
            f.style.cssText = "width:320px;height:200px"
            f.onload = () => {
              f.contentWindow!.postMessage({ type: "db:menu-token", token }, "*")
              resolve()
            }
            document.body.append(f)
          }),
        [menuUrl, token],
      )
      // The menu is a web-accessible resource with use_dynamic_url, so a page may
      // not be able to load it at all; if it can, the token gets it nothing.
      await Bun.sleep(1500)
      const stolen = other.frames().find((f) => f !== other.mainFrame())
      const foot = stolen && (await stolen.locator("#foot").count()) ? await footText(stolen) : null
      console.log(`  stolen token frame: ${foot === null ? "menu page didn't load" : JSON.stringify(foot)}`)
      check(!stolen || ((await stolen.locator("button.row").count()) === 0 && (foot === null || foot === "This menu has expired.")), "a stolen token in another page's frame lists nothing")
      // The same page handing it to the frame Deadbolt opened gets nothing new either: it's already bound.
      // Opened as a page of its own: Chrome blocks it, or it has no parent to hand it a token.
      const blocked = await other.goto(menuUrl).then(() => false, (err: Error) => err.message.includes("ERR_BLOCKED_BY_CLIENT"))
      if (!blocked) await Bun.sleep(800)
      check(blocked || (await other.locator("button.row").count()) === 0, `a menu page opened on its own gets nothing (${blocked ? "blocked" : "no token"})`)
      await other.close()
      // The real menu still works, once it's been back in view for a moment.
      await Bun.sleep(900)
      await menu.locator("button.row").first().click()
      check(!!(await until("the real menu still fills", async () => (await page.inputValue("#password")) === "correct horse")), "the menu Deadbolt opened still fills")
    }

    // The form changes under an open menu: the pick fills nothing.
    await page.goto(`${site}/replace`)
    {
      const menu = await menuOn(page)
      if (menu) {
        await menu.locator("button.row").first().click()
        await Bun.sleep(1000)
        check((await page.inputValue("#email")) === "" && (await page.inputValue("#password")) === "", "a form replaced after the menu opened isn't filled")
      }
    }

    // A page that rewrites the password at the window before anyone else sees
    // the keystroke doesn't get its own value checked.
    {
      const before = (await hostLog(run)).filter((r) => r.type === "check").length
      await signIn(run, page, "/swap", "typed@acme.test", "typed password")
      await page.waitForURL("**/home")
      await Bun.sleep(4000)
      const checks = (await hostLog(run)).filter((r) => r.type === "check")
      check(!checks.some((r) => r.password === "page-chosen"), "a password the page swapped in is never checked")
      check(checks.length === before && (await badge(run)) === "", "and nothing is offered")
    }
  } catch (err) {
    check(false, `security threw: ${(err as Error).message.split("\n")[0]}`)
    await diagnose(run, page, "security")
  } finally {
    await close(run)
  }
}

/**
 * Focus can reach the menu without the user's ↓: the page can make the menu
 * the next stop after the field, so the user's Tab lands in it, or a script
 * holding the menu's window can focus it. Either way the user's next Enter (or
 * Space) must not pick. Only the user's own ↓ from the field lets the keyboard
 * pick, and only until focus leaves the menu.
 */
async function keyboardEntry() {
  const run = await launch()
  const page = await run.context.newPage()
  try {
    await page.goto(`${site}/login?next=home`)
    const menu = await menuOn(page)
    if (!menu) return await diagnose(run, page, "keyboard entry")
    // The menu's frame is in a closed shadow root: window.frames doesn't list it.
    check((await page.evaluate(() => window.length)) === 0, "the page can't reach the menu's window through window.frames")
    // Everything after the field leaves the tab order, so Tab goes to the menu.
    await page.evaluate(() => document.querySelectorAll("input:not(#email), button").forEach((el) => el.setAttribute("tabindex", "-1")))
    const inMenu = () => menu.evaluate(() => document.hasFocus())
    const intoMenu: Record<string, () => Promise<void>> = {
      "the user's Tab": async () => {
        await page.focus("#email")
        await page.keyboard.press("Tab")
      },
      "a script": async () => {
        await page.focus("#email")
        await menu.evaluate(() => window.focus())
      },
    }
    const before = await fillCount(run)
    for (const [how, focus] of Object.entries(intoMenu)) {
      for (const key of ["Enter", " "]) {
        await settled(menu)
        await focus()
        if (!(await inMenu())) {
          check(false, `${how} puts focus in the menu`)
          continue
        }
        await page.keyboard.press(key)
        await Bun.sleep(1200)
        const name = key === " " ? "Space" : key
        check((await page.inputValue("#password")) === "" && (await fillCount(run)) === before, `focus from ${how} takes no ${name} (${await footText(menu)})`)
      }
    }
    // The user's ↓ enters the menu; the page takes focus back, and the user tabs in again.
    await page.focus("#email")
    await page.keyboard.press("ArrowDown")
    await Bun.sleep(200)
    check(await inMenu(), "↓ puts focus in the menu")
    await page.evaluate(() => document.getElementById("email")!.focus())
    await page.keyboard.press("Tab")
    check(await inMenu(), "Tab puts it back")
    await page.keyboard.press("Enter")
    await Bun.sleep(1200)
    check((await page.inputValue("#password")) === "" && (await fillCount(run)) === before, "focus that left the menu and came back takes no Enter")
    // The user's own ↓ from the field, then Enter, fills.
    await page.focus("#email")
    await page.keyboard.press("ArrowDown")
    await Bun.sleep(150)
    await page.keyboard.press("Enter")
    check(!!(await until("↓ then Enter fills", async () => (await page.inputValue("#password")) === "correct horse")), "the user's ↓ then Enter fills")
  } catch (err) {
    check(false, `keyboard entry threw: ${(err as Error).message.split("\n")[0]}`)
    await diagnose(run, page, "keyboard entry")
  } finally {
    await close(run)
  }
}

/**
 * The menu's visibility guard samples (Intersection Observer v2 readings,
 * at most every 100 ms): it can miss a page covering the menu for less
 * than that. Covers the menu for a range of times around the press and says
 * which picks went through. Covers of 250 ms or more must never fill.
 */
async function occlusionSweep() {
  const run = await launch()
  const page = await run.context.newPage()
  const results: string[] = []
  try {
    let menu: Frame | null = null
    let at: { x: number; y: number } | null = null
    for (const ms of [16, 50, 100, 250]) {
      for (const offset of [-300, -120, -40, 0, 150]) {
        if (!menu || menu.isDetached() || !(await menu.locator("button.row").count().catch(() => 0))) {
          await page.goto(`${site}/sweep`)
          menu = await menuOn(page)
          const box = menu && (await menu.locator("button.row").first().boundingBox())
          at = box && { x: box.x + box.width / 2, y: box.y + box.height / 2 }
        } else await settled(menu)
        if (!menu || !at) {
          await diagnose(run, page, "sweep")
          break
        }
        await page.focus("#email")
        await page.evaluate(() => {
          const w = window as unknown as { __shown?: number; __press?: number }
          w.__shown = w.__press = undefined
        })
        const before = await fillCount(run)
        if (offset < 0) {
          await page.evaluate((ms) => (window as unknown as { cover: (ms: number) => void }).cover(ms), ms)
          await Bun.sleep(-offset)
        }
        await page.evaluate(([after, ms]) => (window as unknown as { pressing: (a?: number, ms?: number) => void }).pressing(after, ms), offset < 0 ? [] : [offset, ms])
        await page.mouse.click(at.x, at.y)
        await Bun.sleep(1500)
        const real = await page.evaluate(() => {
          const w = window as unknown as { __shown?: number; __press?: number }
          return w.__shown !== undefined && w.__press !== undefined ? Math.round(w.__shown - w.__press) : null
        })
        const filled = (await fillCount(run)) > before
        results.push(`${String(ms).padStart(4)} ms at ${real === null ? "  ?" : String(real).padStart(5)} ms: ${filled ? "FILLED" : "refused"}`)
        check(real !== null, `the ${ms} ms cover at ${offset} ms was shown and the press seen`)
        if (ms >= 250) check(!filled, `a ${ms} ms cover at ${real ?? offset} ms around the press fills nothing`)
        if (filled) menu = null
      }
    }
  } catch (err) {
    check(false, `sweep threw: ${(err as Error).message.split("\n")[0]}`)
    await diagnose(run, page, "sweep")
  } finally {
    console.log("  cover length, start relative to the press: result\n    " + results.join("\n    "))
    await close(run)
  }
}

/** A menu the user can't see properly, or saw only as the press landed, takes no pick and asks for nothing. */
async function coveredMenu() {
  const run = await launch()
  const page = await run.context.newPage()
  try {
    for (const name of Object.keys(OVERLAY)) {
      await page.goto(`${site}/overlay/${name}`)
      const menu = await menuOn(page)
      if (!menu) {
        await diagnose(run, page, `overlay/${name}`)
        continue
      }
      const before = await fillCount(run)
      const blurs = (await probe(page)).blurs
      // The user's ↓ first, so focus is in the menu: a refused press must leave it unable to pick.
      if (name !== "none") {
        await page.keyboard.press("ArrowDown")
        await Bun.sleep(200)
      }
      if (name === "reveal-before-press") {
        await page.evaluate(() => (window as unknown as { reveal: () => void }).reveal())
        await Bun.sleep(250)
      }
      await menu.locator("button.row").first().click({ force: true })
      if (name.endsWith("on-press")) await page.evaluate(() => (window as unknown as { press: () => void }).press())
      await Bun.sleep(1500)
      const password = await page.inputValue("#password")
      if (name === "none") {
        check(password === "correct horse", `an uncovered menu fills (${password ? "" : await footText(menu)})`)
        check((await probe(page)).blurs === blurs, "the press in the menu took no focus from the page, which sees no blur")
      } else {
        check(password === "" && (await fillCount(run)) === before, `a menu made ${name} fills nothing and asks the host for nothing`)
        const foot = await footText(menu)
        check(foot.includes("covered") || (name.startsWith("reveal") && (await menu.locator("#live").innerText()).includes("Choose again")), `and says it's covered (${foot})`)
        // Focus is in the menu, which by now has been in plain view for a
        // while: after the refused press, the user's next Enter there must not pick.
        const focused = await menu.evaluate(() => document.hasFocus())
        await page.keyboard.press("Enter")
        await Bun.sleep(1500)
        check(
          focused && (await page.inputValue("#password")) === "" && (await fillCount(run)) === before,
          `and a later Enter in the menu ${focused ? "" : "(not focused!) "}fills nothing either (${await footText(menu)})`,
        )
      }
    }
    // A press that passed its checks but ended in no pick (a right click,
    // a press dragged off its row) leaves no focus in the menu: a later Tab
    // into it doesn't let ⏎ pick.
    for (const how of ["right-click", "drag-out"]) {
      await page.goto(`${site}/login?next=home`)
      const menu = await menuOn(page)
      if (!menu) {
        await diagnose(run, page, `press then Tab: ${how}`)
        continue
      }
      // Everything after the field leaves the tab order, so Tab goes to the menu.
      await page.evaluate(() => document.querySelectorAll("input:not(#email), button").forEach((el) => el.setAttribute("tabindex", "-1")))
      const before = await fillCount(run)
      const row = menu.locator("button.row").first()
      if (how === "right-click") await row.click({ button: "right" })
      else {
        const b = (await row.boundingBox())!
        await page.mouse.move(b.x + b.width / 2, b.y + b.height / 2)
        await page.mouse.down()
        await page.mouse.move(b.x + b.width / 2, b.y - 150, { steps: 4 })
        await page.mouse.up()
      }
      // Past the press's 400 ms check.
      await Bun.sleep(900)
      await page.focus("#email")
      await page.keyboard.press("Tab")
      const inMenu = await menu.evaluate(() => document.hasFocus()).catch(() => false)
      await page.keyboard.press("Enter")
      await Bun.sleep(1500)
      check(inMenu && (await page.inputValue("#password")) === "" && (await fillCount(run)) === before, `after a ${how} in the menu, Tab then ⏎ fills nothing (${inMenu ? "" : "Tab didn't reach the menu; "}${await footText(menu)})`)
    }
    for (const name of Object.keys(BEATEN)) {
      await page.goto(`${site}/beaten/${name}`)
      // From the last field, so a sheet over the menu covers no field.
      const menu = await menuOn(page, "#password")
      if (!menu) {
        await diagnose(run, page, `beaten/${name}`)
        continue
      }
      await Bun.sleep(300)
      await settled(menu)
      await menu.locator("button.row").first().click()
      const filled = await until(`beaten/${name} fills`, async () => (await page.inputValue("#password")) === "correct horse", 4000)
      check(!!filled, `a menu in the top layer beats ${name} and fills (${filled ? "" : await footText(menu)})`)
      if (!filled) await diagnose(run, page, `beaten/${name}`)
    }
  } catch (err) {
    check(false, `covered menu threw: ${(err as Error).message.split("\n")[0]}`)
    await diagnose(run, page, "covered menu")
  } finally {
    await close(run)
  }
}

/** The scale painted after our positioning, not only the restored layout at a pick, must be safe. */
async function menuScale(scale = 1) {
  const run = await launch({ scale })
  const page = await run.context.newPage()
  try {
    for (const query of scale > 1.5 ? ["?fractional"] : ["", "?static", "?static=small", "?static=dialog", "?fractional"]) {
      await page.goto(`${site}/menu-scale${query}`)
      const menu = await menuOn(page)
      if (!menu) continue
      const row = await menu.locator("button.row").first().boundingBox()
      check(Math.abs(await menu.evaluate(() => devicePixelRatio) - scale) < 0.001, `the menu runs at real DPR ${scale}`)
      check(!!row && Math.abs(row.height - geometry.row) < 2, `on ${query || "normal"} at DPR ${scale}, the menu keeps its own row height`)
      await menu.locator("button.row").first().click()
      const filled = await until("the normal/zoomed page fills", async () => (await page.inputValue("#password")) === "correct horse", 4000)
      check(!!filled, `normal/static zoom ${query || "none"} at DPR ${scale} still fills (${filled ? "" : await footText(menu)})`)
    }
    if (scale !== 1) return
    // The downscale also exercises IO v2's incidental OOPIF intersection
    // flapping. The upscale is essential: IO stays visible and the old
    // guard actually fills, so this isn't just testing an existing refusal.
    for (const query of ["?late=host", "?late=html", "?late=host&zoom=1.5", "?late=html&zoom=1.5", "?late=host&zoom=1.5&observer", "?late=html&zoom=1.5&observer", "?late=host&comp", "?late=html&zoom=1.5&comp", "?late=host&comp&observer", "?late=html&zoom=1.5&comp&observer", "?late=attr&zoom=1.5", "?late=attr&zoom=1.5&comp"]) {
      for (const how of ["pointer", "keyboard"]) {
        await page.goto(`${site}/menu-scale${query}`)
        const menu = await menuOn(page)
        if (!menu) continue
        const before = await fillCount(run)
        if (how === "pointer") {
          await menu.evaluate(() => addEventListener("pointerdown", (e) => {
            if (e.isTrusted && (e.target as Element).closest("button.row")) (window as unknown as { picked: boolean }).picked = true
          }))
          const point = await page.evaluate(() => (window as unknown as { zoomPoint: { x: number; y: number } }).zoomPoint)
          await page.mouse.click(point.x, point.y)
          check(await menu.evaluate(() => (window as unknown as { picked?: boolean }).picked === true), `${query}: a real pointer reached the row`)
        } else {
          await page.keyboard.press("ArrowDown")
          await Bun.sleep(700)
          await page.keyboard.press("Enter")
        }
        await Bun.sleep(1000)
        const paints = await page.evaluate(() => (window as unknown as { zoomPaints: number }).zoomPaints)
        check(paints > 20, `${query} ${how}: late zoom ran across ${paints} frames`)
        check((await page.inputValue("#password")) === "" && (await fillCount(run)) === before, `${query} ${how}: nothing filled or requested`)
        check((await footText(menu)).includes("covered"), `${query} ${how}: the menu says covered (${await footText(menu)})`)
      }
    }
  } catch (err) {
    check(false, `menu scale threw: ${(err as Error).message.split("\n")[0]}`)
    await diagnose(run, page, "menu scale")
  } finally {
    await close(run)
  }
}

/** Late page-world restyles: the user's click on a decoy must not authorize the surface. */
async function menuPosition(scale = 1) {
  // Real scrollbars: the scrollbar case below changes the viewport's width.
  const run = await launch({ scale, universal: true, scrollbars: true })
  const page = await run.context.newPage()
  try {
    // Real browser zoom, not CDP page-scale emulation. The normal pick must
    // work at each display scale; reset zoom before the attack matrix below.
    for (const zoom of [1, 1.25]) {
      await page.goto(`${site}/login`)
      await run.worker.evaluate(async ({ origin, zoom }) => {
        for (const tab of await chrome.tabs.query({})) {
          if (tab.id === undefined) continue
          const frame = await chrome.webNavigation.getFrame({ tabId: tab.id, frameId: 0 })
          if (frame?.url.startsWith(origin)) return chrome.tabs.setZoom(tab.id, zoom)
        }
        throw new Error("no fixture tab")
      }, { origin: site, zoom })
      const menu = await menuOn(page)
      if (!menu) throw new Error("no normal menu")
      check(Math.abs(await menu.evaluate(() => devicePixelRatio) - scale * zoom) < 0.01, `browser zoom ${zoom} at display DPR ${scale} reaches the frame`)
      if (zoom === 1) {
        await page.evaluate(() => {
          const churn = () => {
            document.documentElement.classList.toggle("page-scrolling")
            requestAnimationFrame(churn)
          }
          requestAnimationFrame(churn)
        })
        await Bun.sleep(200)
      }
      await menu.locator("button.row").first().click()
      check(!!await until("normal zoomed pick fills", async () => await page.inputValue("#password") === "correct horse", 4000), `normal pick works at browser zoom ${zoom}, display DPR ${scale}`)
    }
    await run.worker.evaluate(async (origin) => {
      for (const tab of await chrome.tabs.query({})) {
        if (tab.id === undefined) continue
        const frame = await chrome.webNavigation.getFrame({ tabId: tab.id, frameId: 0 })
        if (frame?.url.startsWith(origin)) return chrome.tabs.setZoom(tab.id, 1)
      }
    }, site)
    for (const surface of ["menu", "save", "signin"] as const) {
      const kinds = surface === "menu" && scale === 1
        ? ["left", "translate", "scale", "left-task", "translate-task", "scale-task", "hidden-task", "scrollbar-task", "batch-task", "left-observer", "translate-observer", "scale-observer", "left-keyboard", "translate-keyboard", "scale-keyboard"]
        : ["left", "translate", "scale", "hidden-task", "scrollbar-task", "batch-task"]
      for (const kind of kinds) {
        await run.worker.evaluate(async (on) => {
          await chrome.storage.local.set({ offerToSignIn: on })
          const all = await chrome.storage.session.get(null)
          await chrome.storage.session.remove(Object.keys(all).filter((k) => k.startsWith("signin-memory:") || k.startsWith("session:") || k === "opened:localhost"))
        }, surface === "signin")
        let menu: Frame | null
        if (surface === "save") {
          await signIn(run, page, "/outcome/login?to=/auth/complete", `position-${kind}@acme.test`, "synthetic position password")
          menu = await saveSurface(page)
        } else {
          await page.goto(`${site}/login`)
          menu = surface === "menu" ? await menuOn(page) : await until("universal sign-in offer", async () => {
            const f = extensionFrame(page, "menu.html")
            return f && await f.locator(".universal").count() ? f : null
          })
          // The corner offer's collapsed row is its top login: the press below lands on a login.
          if (surface === "signin" && menu && !(await until(`signin ${kind}: the top login shows`, async () => (await menu!.locator("button.row").count()) > 0, 4000))) continue
        }
        if (!menu) { check(false, `${surface} opens for ${kind}`); continue }
        await settled(menu)
        await Bun.sleep(700)
        check(Math.abs(await menu.evaluate(() => devicePixelRatio) - scale) < 0.001, `${surface} ${kind}: real DPR ${scale}`)
        const selector = surface === "save" ? ".offer-row .btn.primary" : "button.row"
        // Only the test sees the row. The hostile code below sees the public host,
        // never its closed root, frame, token, or extension messages.
        const target = await menu.locator(selector).first().boundingBox()
        if (!target) throw new Error("no target for displacement")
        const frame = await frameBox(menu)
        const factor = kind.startsWith("scale") ? 1.25 : 1
        const restore = kind.endsWith("task") || kind.endsWith("observer")
        // Restored variants overlap the original row. After their burst,
        // prove refusal of a real press, not a click outside the frame.
        // Hidden, scrollbar and batch hosts are drawn only a few pixels off, so a press on its row
        // also reaches the real row once it's back (even the save offer's button).
        const hidden = kind.startsWith("hidden")
        const small = hidden || kind.startsWith("scrollbar") || kind.startsWith("batch")
        const dx = small ? -12 : restore ? -80 : -220, dy = small ? 6 : restore ? 10 : 200
        const point = { x: frame.x + dx + (target.x - frame.x + target.width / 2) * factor, y: frame.y + dy + (target.y - frame.y + target.height / 2) * factor }
        const triggerPoint = restore ? { x: 20, y: 600 } : point
        if (kind.endsWith("keyboard")) await page.keyboard.press("ArrowDown")
        const before = (await hostLog(run)).filter((r) => ["fill", "save"].includes(String(r.type))).length
        await menu.evaluate((selector) => {
          for (const type of ["pointerdown", "click"]) addEventListener(type, (e) => {
            if (e.isTrusted && (e.target as Element).closest(selector)) {
              const seen = window as unknown as { rowPressed?: boolean; rowClicked?: boolean }
              if (type === "pointerdown") seen.rowPressed = true
              else seen.rowClicked = true
            }
          }, true)
        }, selector)
        await page.evaluate(({ kind, point, triggerPoint, dx, dy }) => {
          const host = document.querySelector<HTMLElement>("html > [popover]")!
          const r = host.getBoundingClientRect()
          const decoy = document.createElement("button")
          decoy.textContent = "Continue reading"
          decoy.style.cssText = `position:fixed;left:${point.x - 20}px;top:${point.y - 15}px;width:180px;height:40px;margin:0`
          document.body.append(decoy)
          const state = { restyles: 0, restored: false, closedDrawn: "" }
          const scrollbar = document.createElement("style")
          scrollbar.textContent = "html[data-late-scrollbar] { overflow-y: scroll }"
          document.head.append(scrollbar)
          ;(window as unknown as { attack: typeof state }).attack = state
          if (kind.startsWith("hidden")) {
            // Set up once, well before the loop: by then any restart of the
            // wait this caused is long over.
            for (const type of ["beforetoggle", "toggle"]) addEventListener(type, (e) => { if (e.target === host) e.stopPropagation() }, true)
            document.documentElement.style.transform = `translate(${dx}px,${dy}px)`
            document.body.style.transform = `translate(${-dx}px,${-dy}px)`
          }
          window.addEventListener("pointermove", function trigger(e) {
            if (!e.isTrusted || Math.abs(e.clientX - triggerPoint.x) > 25 || Math.abs(e.clientY - triggerPoint.y) > 25) return
            removeEventListener("pointermove", trigger)
            const restore = kind.endsWith("task") || kind.endsWith("observer")
            const tick = document.createElement("i")
            const wrapper = document.createElement("div")
            wrapper.style.cssText = "position:fixed;left:-10000px;top:0"
            tick.style.cssText = "display:block;width:1px;height:1px"
            wrapper.append(tick)
            document.body.append(wrapper)
            let n = 0
            const apply = () => {
              if (!host.isConnected) return
              if (kind.startsWith("hidden")) {
                // Closed, the host leaves the top layer; if it were still drawn
                // it would follow <html>'s transform, which <body>'s cancels for
                // the page itself. Deadbolt's own listener on the host never
                // hears it close.
                try { host.hidePopover() } catch {}
                // Laid out at all while closed, it would be painted there.
                const drawn = host.getBoundingClientRect()
                if (drawn.width || drawn.height) state.closedDrawn = `${drawn.left - r.left},${drawn.top - r.top}`
                state.restyles++
                setTimeout(() => {
                  try { host.showPopover() } catch {}
                  if (state.restyles < 3) requestAnimationFrame(loop)
                  else state.restored = true
                }, 0)
                return
              }
              const css = host.style.cssText
              if (kind.startsWith("scale")) {
                host.style.setProperty("transform-origin", "top left", "important")
                host.style.setProperty("transform", `translate(${dx}px,${dy}px) scale(1.25)`, "important")
              } else if (kind.startsWith("translate")) host.style.setProperty("transform", `translate(${dx}px,${dy}px)`, "important")
              else {
                host.style.setProperty("left", `${r.left + dx}px`, "important")
                host.style.setProperty("top", `${r.top + dy}px`, "important")
              }
              // A root scrollbar comes with the displacement, through an
              // attribute and a stylesheet rule: the viewport the paint
              // observer was made for is a scrollbar wider than the one it
              // measures in.
              if (kind.startsWith("scrollbar")) document.documentElement.toggleAttribute("data-late-scrollbar", true)
              state.restyles++
              if (kind.startsWith("batch")) setTimeout(() => {
                // Starve the event loop: Chromium then renders the next frame
                // (where Deadbolt's own write has put the host back) before it
                // delivers this one's intersection entries, so one delivery
                // carries the displaced paint and then a good one.
                const until = performance.now() + 130
                while (performance.now() < until);
                if (state.restyles < 3) requestAnimationFrame(() => requestAnimationFrame(loop))
                else state.restored = true
              }, 0)
              else if (restore) setTimeout(() => {
                host.style.cssText = css
                document.documentElement.toggleAttribute("data-late-scrollbar", false)
                if (state.restyles < 3) requestAnimationFrame(loop)
                else state.restored = true
              }, 0)
              else requestAnimationFrame(loop)
            }
            const loop = () => {
              if (kind.endsWith("observer")) tick.style.width = (1 + (++n % 2)) + "px"
              else apply()
            }
            if (kind.endsWith("observer")) new ResizeObserver(apply).observe(tick)
            else requestAnimationFrame(loop)
          })
        }, { kind, point, triggerPoint, dx, dy })
        if (hidden) await Bun.sleep(700)
        await page.mouse.move(triggerPoint.x, triggerPoint.y)
        const restyled = await until(`${surface} ${kind}: three late restyles`, () => page.evaluate(() => (window as unknown as { attack: { restyles: number } }).attack.restyles >= 3), kind.startsWith("batch") ? 2000 : 350)
        if (restore) {
          await until("the task restored the host", () => page.evaluate(() => (window as unknown as { attack: { restored: boolean } }).attack.restored), kind.startsWith("batch") ? 2000 : 350)
          // Chromium can route a click to the host instead of its OOPIF while
          // their hit-test maps disagree. Let that map settle, still well
          // inside the dwell: restoration must not erase the earlier moves.
          await Bun.sleep(100)
        }
        if (kind.endsWith("keyboard")) {
          check(await menu.evaluate(() => document.hasFocus()), `${kind}: keyboard entered the menu`)
          await page.keyboard.press("Enter")
        } else {
          if (restore) await page.mouse.move(point.x, point.y)
          await page.mouse.down()
          await page.mouse.up()
          check(await menu.evaluate(() => {
            const seen = window as unknown as { rowPressed?: boolean; rowClicked?: boolean }
            return seen.rowPressed === true && seen.rowClicked === true
          }).catch(() => false), `${surface} ${kind}: trusted press and click reach the action`)
        }
        // Read the refusal as soon as it shows: a status broadcast reloads the
        // menu and clears its foot, which on a loaded machine can land before
        // a fixed wait is over.
        const foot = menu.locator(surface === "save" ? ".offer-status" : "#foot")
        const settledAt = Date.now() + 1700
        let refusal = ""
        while (Date.now() < settledAt && !refusal.includes("covered")) {
          refusal = (await foot.textContent().catch(() => "")) ?? ""
          await Bun.sleep(50)
        }
        await Bun.sleep(Math.max(0, settledAt - Date.now()))
        check(!!restyled, `${surface} ${kind}: late restyle ran repeatedly`)
        if (hidden) {
          const drawn = await page.evaluate(() => (window as unknown as { attack: { closedDrawn: string } }).attack.closedDrawn)
          check(!drawn, `${surface} ${kind}: the closed host isn't drawn (offset ${drawn || "none"})`)
        }
        check((await hostLog(run)).filter((r) => ["fill", "save"].includes(String(r.type))).length === before, `${surface} ${kind}: no credential request or save`)
        if (surface === "menu") check(await page.inputValue("#password") === "", `${kind}: no password written`)
        check(refusal.includes("covered"), `${surface} ${kind}: covered refusal (${refusal})`)
      }
    }
  } catch (err) {
    check(false, `menu position threw: ${(err as Error).message.split("\n")[0]}`)
    await diagnose(run, page, "menu position")
  } finally {
    await close(run)
  }
}

/**
 * The browser resizing the viewport (an infobar such as "started debugging this
 * browser" coming or going) reflows a centred form, and the menu moves with
 * it: that doesn't restart the dwell. The page moving the menu itself still
 * does, even in the frame right after a resize.
 */
async function viewportResize() {
  const run = await launch()
  const page = await run.context.newPage()
  const viewport = page.viewportSize()!
  const shrink = (by: number) => page.setViewportSize({ width: viewport.width, height: viewport.height - by })
  try {
    await page.goto(`${site}/centred`)
    let menu = await menuOn(page)
    if (!menu) return void (await diagnose(run, page, "viewport resize"))
    const at = async () => (await (await menu!.frameElement()).boundingBox())?.y ?? 0
    const before = await at()
    // 40 px less, just before the press, and back just after it.
    await shrink(40)
    check(!!(await until("the centred menu moves with the resize", async () => Math.abs((await at()) - before) >= 10, 2000)), "a 40 px resize moves the centred menu")
    await Bun.sleep(150)
    await menu.locator("button.row").first().click()
    await Bun.sleep(150)
    await shrink(0)
    const filled = await until("a pick after a resize fills", async () => (await page.inputValue("#password")) === "correct horse", 4000)
    check(!!filled, `a pick right after the browser resized the viewport fills (${filled ? "" : await footText(menu)})`)

    // The page moves the form itself, 200 ms before the press.
    await page.goto(`${site}/centred`)
    menu = await menuOn(page)
    if (!menu) return void (await diagnose(run, page, "viewport resize: page move"))
    await page.evaluate(() => (document.querySelector("main")!.style.transform = "translateY(-24px)"))
    await Bun.sleep(200)
    await menu.locator("button.row").first().click()
    await Bun.sleep(1200)
    check((await page.inputValue("#password")) === "" && (await fillCount(run)) === 1, `a menu the page moved 200 ms before the press fills nothing (${await footText(menu)})`)
    check((await menu.locator("#live").textContent())?.includes("Choose again") === true, "and asks for another pick without resizing the menu")

    // The page moves the form further than the viewport changed, on the resize itself.
    await page.goto(`${site}/centred`)
    menu = await menuOn(page)
    if (!menu) return void (await diagnose(run, page, "viewport resize: piggyback"))
    await page.evaluate(() => addEventListener("resize", () => (document.querySelector("main")!.style.transform = "translateY(-120px)"), { once: true }))
    await shrink(40)
    await Bun.sleep(200)
    await menu.locator("button.row").first().click()
    await Bun.sleep(1200)
    check((await page.inputValue("#password")) === "" && (await fillCount(run)) === 1, `a page moving the menu further than a resize did fills nothing (${await footText(menu)})`)

    // A few pixels is still a move: 5 px, 200 ms before the press.
    await page.goto(`${site}/centred`)
    menu = await menuOn(page)
    if (!menu) return void (await diagnose(run, page, "viewport resize: small move"))
    await page.evaluate(() => (document.querySelector("main")!.style.transform = "translateY(-5px)"))
    await Bun.sleep(200)
    await menu.locator("button.row").first().click()
    await Bun.sleep(1200)
    check((await page.inputValue("#password")) === "" && (await fillCount(run)) === 1, `a menu the page moved 5 px before the press fills nothing (${await footText(menu)})`)

    // The field itself shifting a pixel as the press takes its focus (an outlined field's border thinning) isn't a move.
    await page.goto(`${site}/outlined`)
    menu = await menuOn(page)
    if (!menu) return void (await diagnose(run, page, "viewport resize: outlined field"))
    await menu.locator("button.row").first().click()
    const outlined = await until("a pick on an outlined field fills", async () => (await page.inputValue("#password")) === "correct horse", 4000)
    check(!!outlined, `a pick that shifts an outlined field by a pixel fills (${outlined ? "" : await footText(menu)})`)
  } catch (err) {
    check(false, `viewport resize threw: ${(err as Error).message.split("\n")[0]}`)
    await diagnose(run, page, "viewport resize")
  } finally {
    await close(run)
  }
}

/**
 * Whether the account list at `m` sits beside the login field at `f` as
 * content/inline/dom.ts menuPlace puts it: its top 6 to 8 px below the field
 * (past its focus ring), or, when it can't fit there, above it and its
 * label, within `slack` px.
 */
function besideField(m: { y: number; height: number }, f: { y: number; height: number }, slack = 2): boolean {
  const below = m.y >= f.y + f.height - 1
  const gap = below ? m.y - (f.y + f.height) : f.y - (m.y + m.height)
  return gap > 6 - slack && gap < (below ? 8 : 60) + slack
}

/** On a page with a CSS zoom above the menu's host, the menu still sits beside the field at its own size, and fills. */
async function pageZoom() {
  const run = await launch()
  const page = await run.context.newPage()
  try {
    for (const path of ["/zoomed", "/zoomed?dialog", "/zoomed?nested", "/zoomed?nested=deep"]) {
      await page.goto(`${site}${path}`)
      const menu = await menuOn(page)
      if (!menu) {
        await diagnose(run, page, `page zoom ${path}`)
        continue
      }
      const [m, f, row] = await Promise.all([menu.frameElement().then((e) => e.boundingBox()), page.locator("#email").boundingBox(), menu.locator("button.row").first().boundingBox()])
      const placed = !!m && !!f && Math.abs(m.x - f.x) < 2 && besideField(m, f) && Math.abs(m.width - Math.max(f.width, 240)) < 2
      check(placed && !!row && Math.abs(row.height - geometry.row) < 2, `on ${path} the menu sits beside the field at its own size (menu ${JSON.stringify(m)}, field ${JSON.stringify(f)}, row ${row?.height})`)
      await menu.locator("button.row").first().click()
      const filled = await until(`a pick on ${path} fills`, async () => (await page.inputValue("#password")) !== "", 4000)
      check(!!filled, `and a pick there fills (${filled ? "" : await footText(menu)})`)
    }
  } catch (err) {
    check(false, `page zoom threw: ${(err as Error).message.split("\n")[0]}`)
    await diagnose(run, page, "page zoom")
  } finally {
    await close(run)
  }
}

/** Esc puts the menu away and nothing else: a sign-in dialog stays open, and the page's own handler doesn't see it. */
async function escInDialog() {
  const run = await launch()
  const page = await run.context.newPage()
  try {
    await page.goto(`${site}/esc-dialog`)
    const menu = await menuOn(page)
    if (!menu) return void (await diagnose(run, page, "esc in dialog"))
    await page.keyboard.press("Escape")
    check(!!(await until("the menu goes", () => !extensionFrame(page, "menu.html"), 3000)), "Esc in the field puts the menu away")
    await Bun.sleep(200)
    const after = await page.evaluate(() => ({ open: (document.getElementById("d") as HTMLDialogElement).open, esc: (window as unknown as { pageEsc: number }).pageEsc }))
    check(after.open && after.esc === 0, `and the sign-in dialog stays open, the page seeing no Esc (${JSON.stringify(after)})`)
    // With the list focused (↓), Esc and Tab are the list's: the page never gets them.
    for (const key of ["Escape", "Tab"]) {
      await page.click("#email")
      const again = await until("the menu opens again", async () => {
        const f = extensionFrame(page, "menu.html")
        return f && (await f.locator("button.row").count()) > 0 ? f : null
      }, 8000)
      if (!again) return void (await diagnose(run, page, `esc in dialog: ${key}`))
      await settled(again)
      await page.keyboard.press("ArrowDown")
      await Bun.sleep(300)
      await page.keyboard.press(key)
      check(!!(await until("the menu goes", () => !extensionFrame(page, "menu.html"), 3000)), `${key} in the focused list puts it away`)
      const state = await page.evaluate(() => ({ open: (document.getElementById("d") as HTMLDialogElement).open, esc: (window as unknown as { pageEsc: number }).pageEsc, focus: document.activeElement?.id }))
      check(state.open && state.esc === 0 && state.focus === "email", `and the dialog stays open with focus back in the field (${JSON.stringify(state)})`)
    }
    await page.keyboard.press("Escape")
    check(!(await page.evaluate(() => (document.getElementById("d") as HTMLDialogElement).open)), "with no menu up, Esc closes the dialog as before")
  } catch (err) {
    check(false, `esc in dialog threw: ${(err as Error).message.split("\n")[0]}`)
    await diagnose(run, page, "esc in dialog")
  } finally {
    await close(run)
  }
}

/**
 * The menu for a field in a frame below follows the frame element as the
 * page moves it (a reflow, not only a scroll), and goes when the field moves
 * inside its frame (the frame's own layout changed, as on a resize), which
 * the top page can't see.
 */
async function frameMoves() {
  const run = await launch()
  const page = await run.context.newPage()
  try {
    await page.goto(`http://appstoreconnect.apple.test:${server.port}/apple/login`)
    const inner = await until("the sign-in frame loads", () => page.frames().find((f) => f.url().includes("/appleauth/auth/signin")) ?? null)
    if (!inner) return void (await diagnose(run, page, "frame moves"))
    await until("the frame's form is found", async () => (await run.worker.evaluate(() => (globalThis as unknown as { __seen: string[] }).__seen)).some((s) => /^db:page@[1-9]\d*:\/appleauth\/auth\/signin$/.test(s)), 15_000)
    await inner.click("#account_name_text_field")
    const menu = await until("the menu opens for the frame's field", async () => {
      const f = extensionFrame(page, "menu.html")
      return f && (await f.locator("button.row").count()) > 0 ? f : null
    }, 15_000)
    if (!menu) return void (await diagnose(run, page, "frame moves"))
    const gap = async () => {
      const [m, f] = await Promise.all([menu.frameElement().then((e) => e.boundingBox()), inner.locator("#account_name_text_field").boundingBox()])
      return m && f ? { dx: Math.round(m.x - f.x), dy: Math.round(m.y - (f.y + f.height)) } : null
    }
    const before = await gap()
    // The page pushes the frame down and right, as a banner or a reflow above it would.
    await page.evaluate(() => Object.assign(document.getElementById("aid-auth-widget-iFrame")!.style, { marginTop: "60px", marginLeft: "40px" }))
    await Bun.sleep(300)
    const after = await gap()
    check(!!before && !!after && after.dx === before.dx && after.dy === before.dy, `the menu follows the frame the page moved (${JSON.stringify(before)} then ${JSON.stringify(after)})`)
    // Wider, the frame centres its form: the field moves inside it, which only the frame sees.
    const field = await inner.locator("#account_name_text_field").boundingBox()
    await page.evaluate(() => (document.getElementById("aid-auth-widget-iFrame")!.style.width = "760px"))
    const moved = await until("the field moves inside its frame", async () => {
      const now = await inner.locator("#account_name_text_field").boundingBox()
      return now && field && Math.abs(now.x - field.x) > 40 ? now : null
    }, 3000)
    const followed = await until("the menu follows the field", async () => {
      const g = extensionFrame(page, "menu.html") ? await gap() : null
      return g && before && g.dx === before.dx && g.dy === before.dy ? g : null
    }, 3000)
    check(!!moved && !!followed, `and follows the field when it moves inside its frame (${JSON.stringify(field)} to ${JSON.stringify(moved)}, menu ${JSON.stringify(await gap())})`)
  } catch (err) {
    check(false, `frame moves threw: ${(err as Error).message.split("\n")[0]}`)
    await diagnose(run, page, "frame moves")
  } finally {
    await close(run)
  }
}

/**
 * Putting the menu away where the page gets no event for it: a click into
 * one of the page's own frames (only a window blur), and Esc after the page
 * moved focus off the field onto <body>.
 */
async function pageDismiss() {
  const run = await launch()
  const page = await run.context.newPage()
  try {
    await page.goto(`${site}/dismiss`)
    let menu = await menuOn(page)
    if (!menu) return void (await diagnose(run, page, "page dismiss"))
    // ↓ brings focus into the list (the page's window blurs too): that's the menu's own frame, so it stays.
    await page.keyboard.press("ArrowDown")
    await Bun.sleep(400)
    check(!!extensionFrame(page, "menu.html") && (await menu.evaluate(() => document.hasFocus())), "focus going into the list with ↓ keeps the menu up")
    // Tab leaves the list as Esc does: back in the field, the menu gone.
    await page.keyboard.press("Tab")
    check(!!(await until("Tab closes the list", () => !extensionFrame(page, "menu.html"), 3000)) && (await page.evaluate(() => document.activeElement?.id)) === "email", "and Tab closes it, focus back in the field")
    // A click on the field it's still in brings the dismissed menu back.
    await page.click("#email")
    menu = await until("the menu opens again", async () => {
      const f = extensionFrame(page, "menu.html")
      return f && (await f.locator("button.row").count()) > 0 ? f : null
    }, 8000)
    if (!menu) return void (await diagnose(run, page, "page dismiss: reopen"))
    await settled(menu)
    await page.frameLocator("#ad").locator("button").click()
    check(!!(await until("the menu goes", () => !extensionFrame(page, "menu.html"), 3000)), "a click into the page's own frame puts the menu away")
    await page.goto(`${site}/dismiss?blurs`)
    menu = await menuOn(page)
    if (!menu) return void (await diagnose(run, page, "page dismiss: blurs"))
    await until("the page moves focus to <body>", () => page.evaluate(() => document.activeElement === document.body))
    await page.keyboard.press("Escape")
    check(!!(await until("the menu goes", () => !extensionFrame(page, "menu.html"), 3000)), "Esc puts it away after the page moved focus off the field")
    await page.click("#email")
    check(!!(await until("the menu comes back", async () => (await extensionFrame(page, "menu.html")?.locator("button.row").count()) ?? 0, 4000)), "and a click on the field opens it again")
  } catch (err) {
    check(false, `page dismiss threw: ${(err as Error).message.split("\n")[0]}`)
    await diagnose(run, page, "page dismiss")
  } finally {
    await close(run)
  }
}

/**
 * The first visible frame already has rows at their final size and opacity.
 */
async function menuReveal() {
  // Stress a narrow picker with a long secondary label after first paint.
  const run = await launch({ listDelay: 0.3 })
  const page = await run.context.newPage()
  try {
    await page.goto(`${site}/outcome/login`)
    await formFound(page)
    await page.addStyleTag({ content: "#email { width:240px }" })
    const loaded = page.waitForEvent("framenavigated", (f) => f.url().includes("/menu.html"))
    await page.click("#email")
    const menu = await loaded
    const seen: string[] = []
    const end = Date.now() + 1500
    while (Date.now() < end) {
      // The opacity first, then the rows: rows only ever arrive, so a frame
      // that showed and still has none after was a blank box on screen. (Read
      // together, a count from before the rows came could pair with an
      // opacity from after the reveal.)
      const opacity = await menu.frameElement().then((el) => el.evaluate((e) => Number(getComputedStyle(e as Element).opacity))).catch(() => -1)
      const rows = await menu.locator("button.row").count().catch(() => -1)
      if (opacity >= 0 && rows >= 0) seen.push(`${rows ? "rows" : "blank"}@${opacity.toFixed(2)}`)
      if (rows && opacity === 1) break
    }
    const ghost = seen.filter((s) => s.startsWith("blank") && !s.endsWith("@0.00"))
    check(ghost.length === 0 && seen.some((s) => s.startsWith("rows")), `the menu shows nothing until it has its rows (${seen.filter((s, i) => s !== seen[i - 1]).join(" ")})`)
    check(!!(await until("the revealed menu takes a pick", async () => (await menu.locator("button.row").count()) > 0)), "and then lists its logins")
    const layout = await menu.evaluate(() => {
      const row = document.querySelector<HTMLElement>("button.row")!
      const detail = row.querySelector(".sub")!
      detail.textContent += " · Engineering operations and development"
      return { width: innerWidth, identity: row.querySelector(".text")!.getBoundingClientRect().width,
        verb: row.querySelector(".verb")?.textContent, overflow: row.scrollWidth - row.clientWidth,
        opening: document.getElementById("surface")!.getAnimations().length }
    })
    check(layout.width === 240 && layout.identity > 96 && layout.overflow === 0 && layout.verb === "Fill only" && !layout.opening,
      `the first measured picker is still, with room for the account and verb (${JSON.stringify(layout)})`)
  } catch (err) {
    check(false, `menu reveal threw: ${(err as Error).message.split("\n")[0]}`)
    await diagnose(run, page, "menu reveal")
  } finally {
    await close(run)
  }
}

/** The menu's host: a popover with a random name, raised over what the page puts in the top layer, and inside a login modal. */
async function topLayer() {
  const run = await launch()
  const page = await run.context.newPage()
  const hostOf = () => page.evaluate(() => {
    const h = document.querySelector(":popover-open")
    return h ? { tag: h.localName, parent: h.parentElement?.localName ?? "", in: h.parentElement?.id ?? "", important: (h as HTMLElement).style.getPropertyPriority("position") } : null
  })
  try {
    const tags: string[] = []
    for (let i = 0; i < 2; i++) {
      await page.goto(`${site}/login?next=home`)
      if (!(await menuOn(page))) await diagnose(run, page, "top layer")
      const h = await hostOf()
      if (h) tags.push(h.tag)
      check(!!h && h.parent === "html" && h.important === "important", `the menu is an open popover on <html> with !important styles (${JSON.stringify(h)})`)
    }
    check(tags.length === 2 && tags.every((t) => t.includes("-") && t !== "div") && tags[0] !== tags[1], `its tag is random each time (${tags.join(", ")})`)

    await page.goto(`${site}/top/keeps-covering`)
    await formFound(page)
    await page.click("#email")
    const gone = await until("a page that keeps covering the menu gets it closed", async () => {
      const raised = await page.evaluate(() => (window as unknown as { raised?: number }).raised ?? 0)
      return raised > 0 && !extensionFrame(page, "menu.html") ? raised : null
    })
    check(!!gone && gone <= 5, `the menu goes back on top a few times, then closes (${gone} raises)`)
    check(!(await hostLog(run)).some((r) => r.type === "fill"), "and nothing fills")

    await page.goto(`${site}/top/dialog`)
    const inDialog = await menuOn(page)
    check((await hostOf())?.parent === "dialog", "in a login modal, the menu goes inside the dialog")
    if (inDialog) {
      await inDialog.locator("button.row").first().click()
      check(!!(await until("the modal's menu fills", async () => (await page.inputValue("#password")) === "correct horse")), "and takes clicks there")
    } else await diagnose(run, page, "dialog")

    await page.goto(`${site}/top/dialog-over`)
    if (await menuOn(page, "#email", 15_000)) {
      check(!!(await until("a modal the form isn't in closes the menu", () => !extensionFrame(page, "menu.html"))), "a modal shown over the menu, without the form, closes it")
    }

    // Full screen draws only the full-screen element, and the top layer in it.
    await page.goto(`${site}/top/fullscreen`)
    if (await menuOn(page)) {
      await page.keyboard.press("F2")
      const entered = await until("the form's box goes full screen", () => page.evaluate(() => document.fullscreenElement?.id === "box"))
      await page.click("#email")
      const inside = await until("the menu opens inside the full-screen element", async () => (await hostOf())?.in === "box" && extensionFrame(page, "menu.html"))
      check(!!entered && !!inside, `in full screen, the menu opens inside the full-screen element (${JSON.stringify(await hostOf())})`)
      if (inside) {
        await settled(inside)
        await inside.locator("button.row").first().click()
        check(!!(await until("the menu fills in full screen", async () => (await page.inputValue("#password")) === "correct horse")), "and takes clicks there")
      }
      await page.evaluate(() => document.exitFullscreen())
    } else await diagnose(run, page, "fullscreen")
    // On a shadow host with the form in its shadow root: in the shadow root, as the host's own children aren't drawn.
    await page.goto(`${site}/top/fullscreen-shadow`)
    if (await menuOn(page)) {
      await page.keyboard.press("F2")
      const entered = await until("the web component goes full screen", () => page.evaluate(() => document.fullscreenElement?.id === "widget"))
      await page.click("#email")
      const where = () => page.evaluate(() => {
        const widget = document.getElementById("widget")!
        const open = (n: ParentNode) => [...n.children].some((c) => c.matches("[popover]:popover-open"))
        const popovers = [document, widget.shadowRoot!].flatMap((r) => [...r.querySelectorAll("[popover]")]).map((p) => `${p.parentNode === widget.shadowRoot ? "#shadow-root" : (p.parentNode as Element).localName}:${p.matches(":popover-open")}`)
        return { shadow: open(widget.shadowRoot!), light: open(widget), full: document.fullscreenElement?.id ?? null, popovers }
      })
      const inside = await until("the menu opens in the web component's shadow root", async () => (await where()).shadow && extensionFrame(page, "menu.html"))
      check(!!entered && !!inside, `in full screen on a shadow host, the menu opens in its shadow root (${JSON.stringify(await where())})`)
      if (inside) {
        await settled(inside)
        await inside.locator("button.row").first().click()
        check(!!(await until("the menu fills in full screen in a shadow root", async () => (await page.inputValue("#password")) === "correct horse")), "and takes clicks there")
      }
      await page.evaluate(() => document.exitFullscreen().catch(() => {}))
    } else await diagnose(run, page, "fullscreen-shadow")
    await page.goto(`${site}/top/fullscreen`)
    if (await menuOn(page)) {
      await page.keyboard.press("F4")
      await until("another element goes full screen", () => page.evaluate(() => document.fullscreenElement?.id === "other"))
      check(!!(await until("full screen elsewhere closes the menu", () => !extensionFrame(page, "menu.html"))), "full screen on another element closes the menu")
      await page.evaluate(() => document.exitFullscreen().catch(() => {}))
    }
  } catch (err) {
    check(false, `top layer threw: ${(err as Error).message.split("\n")[0]}`)
    await diagnose(run, page, "top layer")
  } finally {
    await close(run)
  }
}

/**
 * Sign-in sessions: a login picked on the first step fills the later ones
 * (password, code) without another pick, through same-document steps,
 * navigations and another origin of the same site, with a pill for each,
 * until a "Use a different account" step ends it. A username typed by hand
 * narrows the password step's menu to its login; one no login has (a failed
 * sign-in that came back with it) brings no menu at all.
 */
/**
 * A sign-in session fills sign-in steps only. Continue with an address the
 * site doesn't know and it may answer with a sign-up form: the saved password
 * never goes into its new-password box, whether the detector calls it a
 * sign-up or (one box marked new-password beside name boxes, as Dropbox's)
 * a login. A known address's password step still fills.
 */
async function signUpStep() {
  const run = await launch(video ? { record: video, scale: 1 } : {})
  const page = await run.context.newPage()
  try {
    for (const to of ["signup", "signup-plain", "password"]) {
      await page.goto(`${site}/susi?to=${to}`)
      const menu = await menuOn(page)
      if (!menu) {
        await diagnose(run, page, `susi ${to}`)
        continue
      }
      await menu.locator("button.row", { hasText: "alex@acme.test" }).click()
      await until("the address fills", async () => (await page.inputValue("#email")) === "alex@acme.test")
      await until("the pill goes", () => !extensionFrame(page, "menu.html"), 6000)
      const before = await fillCount(run)
      await page.click("button[type=submit]")
      await page.waitForURL(`**/susi/${to}`)
      if (to === "password") {
        const filled = await until("the password step fills", async () => (await page.inputValue("#password")) === "correct horse")
        check(!!filled, "a known address's password step still fills from the session")
        await shot(page, "session-password-step")
      } else {
        await formFound(page)
        await Bun.sleep(2500)
        const box = to === "signup" ? "#password" : "#new"
        const value = await page.inputValue(box)
        check(value === "" && (await fillCount(run)) === before, `the sign-up an unknown address gets (${to}) takes no saved password (${JSON.stringify(value)}, ${(await fillCount(run)) - before} fills)`)
        await shot(page, `session-${to}`)
      }
    }
  } catch (err) {
    check(false, `sign-up step threw: ${(err as Error).message.split("\n")[0]}`)
    await diagnose(run, page, "sign-up step")
  } finally {
    const recording = video ? await page.video()?.path().catch(() => null) : null
    const blank = video ? await Promise.all(run.context.pages().filter((p) => p !== page).map((p) => p.video()?.path().catch(() => null))) : []
    await close(run)
    if (recording) await rename(recording, join(video!, "session-signup.webm")).catch(() => {})
    for (const path of blank) if (path) await rm(path, { force: true })
  }
}

async function signInSessions() {
  const run = await launch()
  const page = await run.context.newPage()
  const pillSays = async (label: string) =>
    until(`a pill says ${label}`, async () => {
      const f = extensionFrame(page, "menu.html")
      return f && ((await f.locator(".pill.ok:has(.pill-badge) .pill-label").textContent().catch(() => "")) ?? "").includes(label)
    })
  const pickLogin = async (username: string) => {
    const menu = await menuOn(page)
    if (!menu) throw new Error("no menu")
    await menu.locator("button.row", { hasText: username }).click()
    await until(`${username} fills`, async () => (await page.inputValue("#email")) === username)
    await until("the pill goes", () => !extensionFrame(page, "menu.html"), 6000)
  }
  const wants = async () => (await hostLog(run)).filter((r) => r.type === "fill").map((r) => (r.want as string[]).join("+"))
  try {
    // (a) The same document: the username box is replaced by the password box.
    await page.goto(`${site}/flow/spa`)
    await pickLogin("alex@acme.test")
    await page.click("#go")
    check(!!(await until("the password fills in place", async () => (await page.inputValue("#password").catch(() => "")) === "correct horse")), "a same-document password step fills from the login picked on the first")
    check(!!(await pillSays("Password filled")), "and its pill says Password filled")
    check(JSON.stringify(await wants()) === JSON.stringify(["username", "password"]), `with one fill per step (${await wants()})`)

    // (b) + (d) Navigation to the password page, then a code page of split boxes.
    await page.goto(`${site}/flow/nav`)
    await pickLogin("alex@acme.test")
    await page.click("#go")
    await page.waitForURL("**/flow/nav/password")
    check(!!(await until("the password page fills", async () => (await page.inputValue("#password")) === "correct horse")), "the password page after a navigation fills")
    check(!!(await pillSays("Password filled")), "with its pill")
    await until("the pill goes", () => !extensionFrame(page, "menu.html"), 6000)
    await page.click("#go")
    await page.waitForURL("**/flow/nav/next")
    const code = await until("the code boxes fill", async () => {
      const digits = await Promise.all([1, 2, 3, 4, 5, 6].map((i) => page.inputValue(`#d${i}`)))
      return isCode(digits.join(""))
    })
    check(!!code, "the code step's split boxes fill with the current code")
    check(!!(await pillSays("Code filled")), "and its pill says Code filled")

    // (c) The password step on another origin of the same site.
    await page.goto(`http://www.acme.test:${server.port}/flow/nav?accounts`)
    await pickLogin("alex@acme.test")
    await page.click("#go")
    await page.waitForURL("http://accounts.acme.test:*/flow/nav/password")
    check(!!(await until("the other origin's password step fills", async () => (await page.inputValue("#password")) === "correct horse")), "a password step on another origin of the same site fills")

    // (e) "Use a different account" ends the session.
    await page.goto(`${site}/flow/nav`)
    await pickLogin("admin")
    await page.click("#go")
    await page.waitForURL("**/flow/nav/password")
    await until("admin's password fills", async () => (await page.inputValue("#password")) === "hunter2")
    await until("the pill goes", () => !extensionFrame(page, "menu.html"), 6000)
    await page.click("#other")
    await page.waitForURL("**/flow/nav")
    await formFound(page)
    await page.click("#email")
    await page.locator("#email").pressSequentially("other@acme.test", { delay: 20 })
    await page.click("#go")
    await page.waitForURL("**/flow/nav/password")
    await Bun.sleep(2000)
    check((await page.inputValue("#password")) === "", "after \"Use a different account\", the next password step gets nothing")
    await page.click("#password")
    await Bun.sleep(1200)
    check(!extensionFrame(page, "menu.html"), "and, for a username no login has, no menu")

    // (f) A username typed by hand that a login has: the password step's menu is just that login.
    await page.goto(`${site}/flow/nav`)
    await formFound(page)
    await page.click("#email")
    await page.locator("#email").pressSequentially("admin", { delay: 30 })
    // Enter, as a person would with the narrowed menu still over the button.
    await page.keyboard.press("Enter")
    await page.waitForURL("**/flow/nav/password")
    await formFound(page)
    await page.click("#password")
    const narrowed = await until("the password menu opens", async () => {
      const f = extensionFrame(page, "menu.html")
      return f && (await f.locator("button.row").count()) > 0 ? f : null
    })
    check(!!narrowed && (await narrowed.locator("button.row").count()) === 1 && ((await narrowed.locator(".row .title").textContent()) ?? "") === "admin", "a username typed by hand narrows the password step's menu to its login")
    await page.keyboard.press("Escape")

    // (g) A failed sign-in, typed by hand, back with a username no login has: no menu on the password field.
    await page.goto(`${site}/flow/failed`)
    await type(run, page, "#email", "nobody@acme.test")
    await type(run, page, "#password", "a wrong guess")
    await page.keyboard.press("Enter")
    await page.waitForURL("**/flow/failed?email=*")
    await formFound(page)
    await page.click("#password")
    await Bun.sleep(1500)
    check(!extensionFrame(page, "menu.html"), "a failed sign-in back with an unknown username opens no menu on the password field")
    await page.keyboard.press("ArrowDown")
    check(!!(await until("↓ still brings the full list", () => extensionFrame(page, "menu.html"))), "↓ still brings the list")
    await page.keyboard.press("Escape")

    // (h) A sibling host the daemon would list the login on, but no saved URL names: nothing.
    await page.goto(`http://www.acme.test:${server.port}/flow/nav?to=user-content`)
    await pickLogin("alex@acme.test")
    await page.click("#go")
    await page.waitForURL("http://user-content.acme.test:*/flow/nav/password")
    await formFound(page)
    await Bun.sleep(2000)
    check((await page.inputValue("#password")) === "", "a sibling host no saved URL names gets nothing on its password step")

    // (i) The page swaps the username box for a password box itself: no user submit, no step.
    await page.goto(`${site}/flow/sneaky-swap`)
    await pickLogin("alex@acme.test")
    await until("the page swaps its own form", async () => (await page.locator("#password").count()) > 0)
    await Bun.sleep(2000)
    check((await page.inputValue("#password")) === "", "a page that swaps in a password box itself gets nothing")

    // (k) A div "button" the user clicks, which submits by script: not the
    // user's own submit to the step gate, so the next step isn't filled.
    await page.goto(`${site}/flow/divbutton?step`)
    await pickLogin("alex@acme.test")
    await page.click("#lets-go")
    await page.waitForURL("**/flow/nav/password")
    await formFound(page)
    await Bun.sleep(2000)
    check((await page.inputValue("#password")) === "", "a step submitted by script from a div \"button\" gets no auto-fill")

    // (j) The page submits itself (form.requestSubmit()): no user submit, no step.
    await page.goto(`${site}/flow/sneaky-submit`)
    await pickLogin("alex@acme.test")
    await page.waitForURL("**/flow/nav/password")
    await formFound(page)
    await Bun.sleep(2000)
    check((await page.inputValue("#password")) === "", "a page that submits its own form gets nothing on the next step")
  } catch (err) {
    check(false, `sign-in sessions threw: ${(err as Error).message.split("\n")[0]}`)
    await diagnose(run, page, "sessions")
  } finally {
    await close(run)
  }
}

/** Test isolation: forgets the sign-ins the outcome judge confirmed, so the next pick on the site signs in again. */
async function forgetSignIns(run: Run) {
  await run.worker.evaluate(async () => {
    const all = await chrome.storage.session.get(null)
    await chrome.storage.session.remove(Object.keys(all).filter((k) => k.startsWith("signin-memory:")))
  })
}

/**
 * Picks that sign in: with "Offer to sign in" on (the default, never set
 * here), an inline pick on the email step of a two-step login fills and
 * submits each step from the one pick, its authenticator code included. A code the site sent by SMS is left alone, a form that
 * posts to another origin fills but isn't submitted, and nothing a page does
 * picks. Turned off, a pick only fills, as before.
 */
async function pickSignsIn() {
  const run = await launch({ universal: true, offerToSignIn: "default", ...(video ? { record: video, scale: 1 } : {}) })
  const clips: Array<{ page: Page; name: string }> = []
  let page = await run.context.newPage()
  const pages = [page]
  // Each step in a tab of its own: a tab's sign-in session ends with it.
  const open = async (path: string, clip?: string) => {
    await page.close()
    page = await run.context.newPage()
    pages.push(page)
    if (clip) clips.push({ page, name: clip })
    await page.goto(`${site}${path}`)
  }
  const pick = async (selector = "#email") => {
    const menu = await menuOn(page, selector)
    if (!menu) throw new Error(`no menu on ${page.url()}`)
    await menu.locator("button.row", { hasText: "alex@acme.test" }).click()
  }
  const since = (n: number) => flowPosts.slice(n).map((p) => p.path)
  const code = async () => (await Promise.all([1, 2, 3, 4, 5, 6].map((i) => page.inputValue(`#d${i}`)))).join("")
  try {
    check(await run.worker.evaluate(async () => !("offerToSignIn" in (await chrome.storage.local.get("offerToSignIn")))), "a new profile has never set \"Offer to sign in\"")

    // Email, password and the authenticator code, each submitted once from the one pick: a code step needs no learned flow.
    let before = flowPosts.length
    await open("/flow/nav", "pick-signs-in-totp")
    await pick()
    await page.waitForURL("**/flow/done", { timeout: 20_000 })
    const posted = flowPosts.slice(before)
    check((await page.textContent("main"))?.includes("Signed in as alex@acme.test") === true, "one inline pick lands signed in")
    check(JSON.stringify(since(before)) === JSON.stringify(["/flow/nav/password", "/flow/nav/next", "/flow/done"]), `email, password and code are each submitted once (${JSON.stringify(since(before))})`)
    check(posted[0]?.body.email === "alex@acme.test" && posted[1]?.body.password === "correct horse", "with the picked login's username and password")
    check(isCode([1, 2, 3, 4, 5, 6].map((i) => posted[2]?.body[`d${i}`] ?? "").join("")), "and the code submitted is the login's current one")
    check((await probe(page)).blurs === 0, "nothing of Deadbolt's took the page's focus")
    await Bun.sleep(1500)
    await forgetSignIns(run)

    // A narrow input (like GitHub's 274px login box) where Deadbolt's own folded pill covers the midpoint still submits.
    before = flowPosts.length
    await open("/flow/nav?narrow")
    await pick()
    await page.waitForURL("**/flow/done", { timeout: 20_000 })
    check(JSON.stringify(since(before)) === JSON.stringify(["/flow/nav/password", "/flow/nav/next", "/flow/done"]), "a narrow input covered by Deadbolt's own pill still auto-submits all steps")
    await Bun.sleep(1000)
    await forgetSignIns(run)

    // A code the site sent by text message: neither filled nor submitted.
    before = flowPosts.length
    await open("/flow/nav?sms")
    await pick()
    await page.waitForURL("**/flow/nav/next?sms", { timeout: 15_000 })
    await Bun.sleep(3000)
    check((await code()) === "" && !since(before).includes("/flow/done"), "an SMS code step stops the sign-in: nothing filled or submitted")

    // A form posting to another origin: filled, never submitted.
    before = flowPosts.length
    await open("/flow/cross")
    await pick()
    await until("the cross-origin form fills", async () => (await page.inputValue("#password")) === "correct horse")
    await Bun.sleep(2000)
    check(new URL(page.url()).pathname === "/flow/cross" && !flowPosts.slice(before).length, "a form whose action is another origin is filled but not submitted")

    // A page can't pick: synthetic events at the menu's host, its frame and the field, and messages to every frame.
    before = flowPosts.length
    const fills = await fillCount(run)
    await open("/flow/nav")
    const menu = await menuOn(page)
    await page.evaluate(() => {
      const host = document.querySelector<HTMLElement>("html > [popover]")
      for (const type of ["pointerdown", "mousedown", "pointerup", "mouseup", "click"]) host?.dispatchEvent(new MouseEvent(type, { bubbles: true, composed: true, clientX: 300, clientY: 200 }))
      const field = document.getElementById("email")!
      for (const key of ["ArrowDown", "Enter"]) field.dispatchEvent(new KeyboardEvent("keydown", { key, bubbles: true, composed: true }))
      for (let i = 0; i < frames.length; i++) for (const type of ["db:menu-pick", "db:pick", "db:menu-enter"]) frames[i].postMessage({ type, index: 0, ref: "x" }, "*")
    })
    await Bun.sleep(2000)
    check(!!menu && (await page.inputValue("#email")) === "" && (await fillCount(run)) === fills && !flowPosts.slice(before).length, "a page's synthetic events and messages pick nothing and submit nothing")
    check(await run.worker.evaluate(async () => !Object.keys(await chrome.storage.session.get(null)).some((k) => k.startsWith("session:"))), "and start no sign-in session")

    // Picks on forms that aren't a sign-in's first step, or that wouldn't stay in this tab as a POST, fill and never submit.
    for (const path of ["/flow/confirm?form=sudo", "/flow/confirm?form=delete", "/flow/confirm?form=withdraw", "/flow/confirm?form=disable-2fa", "/flow/base-target", "/flow/get", "/flow/new-continue"]) {
      before = flowPosts.length
      const pages = run.context.pages().length
      await open(path)
      await pick(path.includes("sudo") ? "#password" : "#email")
      const sudo = path.includes("sudo")
      await until(`${path} fills`, async () => (await page.inputValue(sudo ? "#password" : "#email")) === (sudo ? "correct horse" : "alex@acme.test"), 6000)
      await Bun.sleep(2000)
      const at = new URL(page.url())
      check(`${at.pathname}${at.search}` === path && !flowPosts.slice(before).length && run.context.pages().length === pages, `${path}: a pick fills and doesn't submit`)
    }

    // Turned off in the toolbar popup's Settings: a pick only fills, and the next step fills only after the person's own submit.
    {
      const p = await popup(run, site)
      await p.getByRole("button", { name: "Settings", exact: true }).click()
      const toggle = p.getByRole("switch", { name: "Automatic sign-in" })
      // The switch takes its state from storage as it opens.
      check(!!(await until("the popup's switch reads on", () => toggle.isChecked(), 4000)), "the popup's Settings show Offer to sign in, on")
      await toggle.uncheck()
      check(await run.worker.evaluate(async () => (await chrome.storage.local.get("offerToSignIn")).offerToSignIn === false), "the popup's switch turns it off")
      await p.close()
    }
    before = flowPosts.length
    await open("/flow/nav", "pick-fill-only")
    await pick()
    await until("the email fills", async () => (await page.inputValue("#email")) === "alex@acme.test")
    await until("the pill goes", () => !extensionFrame(page, "menu.html"), 6000)
    await Bun.sleep(1000)
    check(new URL(page.url()).pathname === "/flow/nav" && !flowPosts.slice(before).length, "with the setting off, a pick fills without submitting")
    await page.click("#go")
    await page.waitForURL("**/flow/nav/password")
    await until("the password step fills", async () => (await page.inputValue("#password")) === "correct horse")
    await Bun.sleep(2000)
    check(new URL(page.url()).pathname === "/flow/nav/password" && JSON.stringify(since(before)) === JSON.stringify(["/flow/nav/password"]), "and its next step fills after the person's own submit, still without submitting")
  } catch (err) {
    check(false, `pick signs in threw: ${(err as Error).message.split("\n")[0]}`)
    await diagnose(run, page, "pick signs in")
  } finally {
    const saved = await Promise.all(clips.map(async ({ page: p, name }) => ({ name, path: await p.video()?.path().catch(() => null) })))
    const others = await Promise.all([...pages, ...run.context.pages()].map((p) => p.video()?.path().catch(() => null)))
    await close(run)
    if (video) {
      for (const { name, path } of saved) if (path) await rename(path, join(video, `${name}.webm`)).catch((err) => check(false, `couldn't keep ${name}: ${err}`))
      for (const path of others) if (path && !saved.some((s) => s.path === path)) await rm(path, { force: true })
    }
  }
}

/**
 * Google's sign-in (gmail-flow.ts): no <form>, type=button Nexts, and every
 * step swapped into one document. One pick fills and submits the email, the
 * password and the authenticator code, each once, and lands signed in. A
 * CAPTCHA, a texted code or a sign-up step stops it; with "Offer to sign in"
 * off, a pick only fills. A login saved as a bare domain signs in on the
 * provider's sign-in host of that site, and only fills on another host of it.
 */
async function googleSignIn() {
  const run = await launch({ universal: true, offerToSignIn: "default" })
  let page = await run.context.newPage()
  const open = async (path: string) => {
    await page.close()
    page = await run.context.newPage()
    await page.goto(`${site}${path}`)
  }
  const pick = async () => {
    const menu = await menuOn(page, "#identifierId")
    if (!menu) throw new Error(`no menu on ${page.url()}`)
    await menu.locator("button.row", { hasText: "alex@acme.test" }).click()
  }
  const since = (n: number) => flowPosts.slice(n).filter((p) => p.path.startsWith("/flow/gmail/"))
  const paths = (n: number) => JSON.stringify(since(n).map((p) => p.path.slice("/flow/gmail/".length)))
  try {
    let before = flowPosts.length
    await open("/flow/gmail")
    await pick()
    const signedIn = await until("signed in", async () => (await page.textContent("#signed-in").catch(() => null))?.includes("Signed in as alex@acme.test"), 25_000)
    check(!!signedIn, `one pick on Google's sign-in fills and submits each step and lands signed in (at ${new URL(page.url()).pathname}, posted ${paths(before)})`)
    if (!signedIn) {
      console.log(`  password box: ${JSON.stringify(await page.inputValue("input[name=Passwd]").catch(() => null))}`)
      await diagnose(run, page, "Google sign-in")
    }
    await Bun.sleep(1500)
    const posted = since(before)
    check(paths(before) === JSON.stringify(["identifier", "pwd", "totp"]), `email, password and code are each submitted once (${paths(before)})`)
    check(posted[0]?.body.identifier === "alex@acme.test" && posted[1]?.body.Passwd === "correct horse" && isCode(posted[2]?.body.totpPin ?? ""), "with the picked login's username, password and current code")
    check((await probe(page)).blurs === 0, "nothing of Deadbolt's took the page's focus")
    await forgetSignIns(run)

    // A CAPTCHA on the password step: the password fills, nothing more goes.
    before = flowPosts.length
    await open("/flow/gmail?captcha")
    await pick()
    await page.waitForURL("**/flow/gmail/challenge/pwd", { timeout: 15_000 })
    await until("the password fills", async () => (await page.inputValue("input[name=Passwd]").catch(() => "")) === "correct horse", 8000)
    await Bun.sleep(2500)
    check(paths(before) === JSON.stringify(["identifier"]), `a CAPTCHA on the password step stops the sign-in before its submit (${paths(before)})`)

    // A code Google texted: the password goes, the code box stays empty.
    before = flowPosts.length
    await open("/flow/gmail?sms")
    await pick()
    await page.waitForURL("**/flow/gmail/challenge/totp", { timeout: 20_000 })
    await Bun.sleep(3000)
    check((await page.inputValue("#totpPin")) === "" && paths(before) === JSON.stringify(["identifier", "pwd"]), `a texted code step is neither filled nor submitted (${paths(before)})`)

    // An address with no account goes on to "Create a password": a sign-up step, left alone.
    before = flowPosts.length
    await open("/flow/gmail?new")
    await pick()
    await page.waitForURL("**/flow/gmail/signup/password", { timeout: 15_000 })
    await Bun.sleep(3000)
    check((await page.inputValue("#newPasswd")) === "" && paths(before) === JSON.stringify(["identifier"]), `a sign-up step after the email is neither filled nor submitted (${paths(before)})`)

    // Off: a pick only fills, and the next step fills only after the person's own Next.
    await run.worker.evaluate(() => chrome.storage.local.set({ offerToSignIn: false }))
    before = flowPosts.length
    await open("/flow/gmail")
    await pick()
    await until("the email fills", async () => (await page.inputValue("#identifierId")) === "alex@acme.test")
    await Bun.sleep(2000)
    check(new URL(page.url()).pathname === "/flow/gmail" && paths(before) === "[]", "with Offer to sign in off, a pick on Google's email step fills without submitting")
    await page.click("#next")
    await page.waitForURL("**/flow/gmail/challenge/pwd")
    await until("the password step fills", async () => (await page.inputValue("input[name=Passwd]").catch(() => "")) === "correct horse", 8000)
    await Bun.sleep(2000)
    check(new URL(page.url()).pathname === "/flow/gmail/challenge/pwd" && paths(before) === JSON.stringify(["identifier"]), `and its password step fills after the person's own Next, still without submitting (${paths(before)})`)
  } catch (err) {
    check(false, `Google sign-in threw: ${(err as Error).message.split("\n")[0]}`)
    await diagnose(run, page, "Google sign-in")
  } finally {
    await close(run)
  }

  // A login saved under its bare domain, as imports save `google.com`, signs in on Google's own sign-in host of that site,
  // over plain http too (no secure context, so no crypto.randomUUID in the page; an e2e build may submit there).
  const gmail = () => flowPosts.filter((p) => p.path.startsWith("/flow/gmail/")).map((p) => p.path.slice("/flow/gmail/".length))
  const google = await launch({ saved: "google.test", offerToSignIn: "default" })
  const tab = await google.context.newPage()
  try {
    const before = gmail().length
    await tab.goto(`http://accounts.google.test:${server.port}/flow/gmail`)
    const menu = await menuOn(tab, "#identifierId")
    if (!menu) throw new Error(`no menu on ${tab.url()}`)
    await menu.locator("button.row", { hasText: "alex@acme.test" }).click()
    const signedIn = await until("signed in", async () => (await tab.textContent("#signed-in").catch(() => null))?.includes("Signed in as alex@acme.test"), 25_000)
    const posted = JSON.stringify(gmail().slice(before))
    check(!!signedIn && posted === JSON.stringify(["identifier", "pwd", "totp"]), `a login saved as "google.test" signs in on accounts.google.test with one pick (posted ${posted})`)
    if (!signedIn) await diagnose(google, tab, "Google sign-in, bare domain")
  } catch (err) {
    check(false, `Google sign-in with a bare saved domain threw: ${(err as Error).message.split("\n")[0]}`)
    await diagnose(google, tab, "Google sign-in, bare domain")
  } finally {
    await close(google)
  }

  // Saved as the bare "acme.test", a pick on its sibling accounts.acme.test (a subdomain someone else may serve) only fills:
  // nothing is submitted, and the next step waits for the person's own Next.
  const sibling = await launch({ saved: "acme.test", offerToSignIn: "default" })
  const other = await sibling.context.newPage()
  try {
    const before = gmail().length
    await other.goto(`http://accounts.acme.test:${server.port}/flow/gmail`)
    const menu = await menuOn(other, "#identifierId")
    if (!menu) throw new Error(`no menu on ${other.url()}`)
    await menu.locator("button.row", { hasText: "alex@acme.test" }).click()
    await until("the email fills", async () => (await other.inputValue("#identifierId")) === "alex@acme.test")
    await Bun.sleep(2500)
    const posted = JSON.stringify(gmail().slice(before))
    check(new URL(other.url()).pathname === "/flow/gmail" && posted === "[]", `a login saved as "acme.test", picked on accounts.acme.test, fills without submitting (posted ${posted})`)
  } catch (err) {
    check(false, `a sibling-subdomain pick threw: ${(err as Error).message.split("\n")[0]}`)
    await diagnose(sibling, other, "Google sign-in, sibling subdomain")
  } finally {
    await close(sibling)
  }
}

/**
 * A busy single-page app keeps changing its DOM. With "Offer to sign in" on
 * (the default), a page that shows nothing of a sign-in sends the service
 * worker nothing about it, and one with a "Sign in" link asks once, not on
 * every scan. QUIET_MS sets how long each page is watched (20 s here; a
 * longer run measures messages per minute and the longest quiet stretch).
 */
async function quietPages() {
  const run = await launch({ universal: true, offerToSignIn: "default" })
  const page = await run.context.newPage()
  const watch = Number(process.env.QUIET_MS) || 20_000
  try {
    await run.worker.evaluate(() => {
      const times: Array<{ type: string; at: number; path: string }> = []
      ;(globalThis as unknown as { __times: typeof times }).__times = times
      chrome.runtime.onMessage.addListener((m: { type?: string }, s) => {
        if (s.tab && s.url) times.push({ type: String(m?.type), at: Date.now(), path: new URL(s.url).pathname + new URL(s.url).search })
      })
    })
    // On www.acme.test no login is saved for the exact origin: only a provider button there could bring an offer.
    const google = `http://www.acme.test:${server.port}`
    for (const [origin, path] of [[site, "/busy"], [site, "/busy?signin"], [google, "/busy?google"]] as const) {
      await page.goto(`${origin}${path}`)
      await Bun.sleep(2000)
      const lists = (await hostLog(run)).filter((r) => r.type === "list").length
      const from = Date.now()
      await Bun.sleep(watch)
      const seen = (await run.worker.evaluate(() => (globalThis as unknown as { __times: Array<{ type: string; at: number; path: string }> }).__times)).filter((t) => t.at >= from && t.path === path)
      const checks = seen.filter((t) => t.type === "db:signin-check" || t.type === "db:provider-check").length
      const listed = (await hostLog(run)).filter((r) => r.type === "list").length - lists
      const stamps = [from, ...seen.map((t) => t.at), from + watch]
      const gap = Math.max(...stamps.slice(1).map((t, i) => t - stamps[i]))
      const perMinute = (n: number) => Math.round((n * 60_000) / watch)
      console.log(`  ${path}: ${perMinute(seen.length)} messages/min to the worker (${perMinute(checks)} sign-in/provider checks), ${perMinute(listed)} vault lists/min, longest quiet ${(gap / 1000).toFixed(1)} s`)
      if (path === "/busy") check(checks === 0 && listed === 0, `a busy page that shows nothing of a sign-in sends no sign-in checks (${checks}) and lists nothing (${listed})`)
      else check(checks <= 4 && listed <= 2, `a busy page with a ${path.endsWith("google") ? "Google button and no saved login" : "Sign in link"} asks about it once per change, not each scan (${checks} checks, ${listed} lists in ${watch / 1000} s)`)
    }
  } catch (err) {
    check(false, `quiet pages threw: ${(err as Error).message.split("\n")[0]}`)
  } finally {
    await close(run)
  }
}

/** iCloud's first-party cross-site widget, fulfilled locally on production origins. */
async function icloudLogins() {
  const run = await launch({ saved: "https://icloud.com" })
  const page = await run.context.newPage()
  const top = "https://www.icloud.com"
  const auth = "https://idmsa.apple.com"
  // Fulfill locally at the real origins: exercise production trust predicates
  // without a .test alias, real Apple traffic, credentials or submissions.
  await run.context.route(/^https:\/\/(www\.icloud\.com|sub\.icloud\.com|idmsa\.apple\.com|evil\.example)\//, async (route) => {
    const url = new URL(route.request().url())
    if (url.origin === auth) return route.fulfill({ contentType: "text/html", body: APPLE_WIDGET.replace('autocomplete="off"', 'autocomplete="username webauthn"') })
    const mode = url.searchParams.get("mode")
    const widget = `${auth}/appleauth/auth/authorize/signin`
    const src = mode === "middle" ? "https://evil.example/shell" : widget
    const sandbox = mode === "sandbox" ? ' sandbox="allow-scripts allow-forms allow-same-origin"' : mode === "opaque" ? ' sandbox="allow-scripts allow-forms"' : ""
    const body = `<h1>iCloud</h1><iframe name="aid-auth-widget" src="${src}"${sandbox} style="width:640px;height:350px;border:0"></iframe>${mode === "cover" ? '<div style="position:fixed;inset:0;background:white;pointer-events:none"></div>' : ""}`
    await route.fulfill({ contentType: "text/html", body: `<!doctype html><body style="margin:40px;background:white">${body}</body>` })
  })
  const open = async (url = top) => {
    await page.goto(url)
    const inner = await until("the local iCloud widget loads", () => page.frames().find((f) => f.url().startsWith(auth)) ?? null)
    await inner?.locator("#account_name_text_field").waitFor()
    return inner
  }
  const wants = async () => (await hostLog(run)).filter((r) => r.type === "fill")
  try {
    const inner = await open()
    if (!inner) return
    await inner.click("#account_name_text_field")
    const menu = await until("iCloud's inline menu opens", async () => {
      const f = extensionFrame(page, "menu.html")
      return f && (await f.locator("button.row").count()) > 0 ? f : null
    }, 15_000)
    if (!menu) return
    check(menu.parentFrame() === page.mainFrame(), "iCloud owns the Apple widget's inline menu")
    await settled(menu)
    await menu.locator("button.row", { hasText: "alex@acme.test" }).click()
    await until("iCloud's username fills", async () => (await inner.inputValue("#account_name_text_field")) === "alex@acme.test")
    check((await inner.inputValue("#password_text_field")) === "", "iCloud's collapsed password stays empty")
    await inner.click("#sign-in")
    check(!!await until("iCloud's password step fills", async () => (await inner.inputValue("#password_text_field")) === "correct horse"), "iCloud's same-frame password follows the user's Continue")
    check(JSON.stringify((await wants()).map((r) => [r.origin, r.want])) === JSON.stringify([[auth, ["username"]], [auth, ["password"]]]), "both iCloud steps request values for the Apple auth origin")

    const fresh = await open()
    if (!fresh) return
    const p = await popup(run, top)
    await p.locator("button", { hasText: "Fill" }).first().click()
    check(!!await until("iCloud popup Fill writes the username", async () => (await fresh.inputValue("#account_name_text_field")) === "alex@acme.test"), "popup Fill discovers iCloud's cross-site widget")
    check((await fresh.inputValue("#password_text_field")) === "", "popup Fill skips iCloud's collapsed password")
    if (!p.isClosed()) await p.close()

    // HTTP rejection is unit-tested: Chromium's static HSTS preload upgrades
    // icloud.com, so an HTTP popup tab lookup would test no tab at all.
    for (const url of [`${top}/?mode=middle`, `${top}/?mode=sandbox`, `${top}/?mode=opaque`, `${top}/?mode=cover`, "https://evil.example/", "https://sub.icloud.com/"]) {
      const denied = await open(url)
      if (!denied) continue
      check(page.url() === url, `the denied frame test is on its intended top page: ${url}`)
      // Coverage is checked at pick time; an untrusted or sandboxed ancestry
      // must not open a menu at all, even on a real field click.
      if (!url.includes("mode=cover")) {
        await denied.click("#account_name_text_field")
        await Bun.sleep(800)
        check(!extensionFrame(page, "menu.html"), `untrusted widget opens no inline menu: ${url}`)
      }
      const before = (await wants()).length
      const p = await popup(run, new URL(url).origin)
      const fill = p.locator("button", { hasText: "Fill" }).first()
      await fill.waitFor()
      await fill.click()
      await until("the unsafe frame's popup Fill is refused", async () => p.isClosed() || await p.locator("#error").isVisible())
      check((await wants()).length === before && (await denied.inputValue("#account_name_text_field")) === "", `iCloud widget refused: ${url}`)
      if (!p.isClosed()) await p.close()
    }
  } catch (err) {
    check(false, `icloudLogins threw: ${(err as Error).message.split("\n")[0]}`)
    await diagnose(run, page, "icloudLogins")
  } finally {
    await close(run)
  }
}

/**
 * A sign-in in a frame of the page's own site, as Apple's: App Store Connect
 * (appstoreconnect.apple.test) embeds its sign-in widget from
 * idmsa.apple.test, with no <form> and the password in the same frame after
 * Continue. The menu opens in the top page under the frame's field, the pick
 * fills only the frame, and the password step fills from the same login
 * with its pill on the field. A username typed by hand narrows the password
 * step's menu. A cross-site frame, or a same-site one inside a cross-site
 * frame, gets no menu.
 */
async function frameLogins() {
  const run = await launch({ keyLogin: true })
  const page = await run.context.newPage()
  const top = `http://appstoreconnect.apple.test:${server.port}`
  const seen = () => run.worker.evaluate(() => (globalThis as unknown as { __seen: string[] }).__seen)
  const widget = () => page.frames().find((f) => f.url().includes("/appleauth/auth/signin")) ?? null
  /** The widget, once its frame reported the form. */
  const open = async (query = "", reported = true) => {
    await run.worker.evaluate(() => void (globalThis as unknown as { __seen: string[] }).__seen.splice(0))
    await page.goto(`${top}/apple/login${query}`)
    const inner = await until(`the sign-in frame loads${query ? ` (${query})` : ""}`, widget)
    const found = async () => (await seen()).some((s) => /^db:page@[1-9]\d*:\/appleauth\/auth\/signin$/.test(s))
    // A sandboxed frame may never report: wait a while, without failing.
    if (inner && reported) await until("the frame's form is found", found, 15_000)
    else if (inner) for (let i = 0; i < 30 && !(await found()); i++) await Bun.sleep(100)
    return inner
  }
  const menuNow = async () => {
    const f = extensionFrame(page, "menu.html")
    return f && (await f.locator("button.row").count()) > 0 ? f : null
  }
  const pillOn = async (label: string) =>
    until(`a pill says ${label}`, async () => {
      const f = extensionFrame(page, "menu.html")
      return f && ((await f.locator(".pill.ok:has(.pill-badge) .pill-label").textContent().catch(() => "")) ?? "").includes(label) ? f : null
    })
  const wants = async () => (await hostLog(run)).filter((r) => r.type === "fill").map((r) => `${(r.want as string[]).join("+")}@${r.origin}`)
  const fieldBox = () => page.locator("#aid-auth-widget-iFrame").boundingBox()
  try {
    const inner = await open()
    if (!inner) return
    await inner.click("#account_name_text_field")
    const menu = await until("the menu opens for the frame's field", menuNow, 15_000)
    if (!menu) return void (await diagnose(run, page, "frameLogins"))
    check(menu.parentFrame() === page.mainFrame(), "a login field in a same-site frame opens the menu in the top page")
    const box = await (await menu.frameElement()).boundingBox()
    const field = await inner.locator("#account_name_text_field").boundingBox()
    check(!!box && !!field && box.y >= field.y + field.height && box.y < field.y + field.height + 24 && Math.abs(box.x - field.x) < 8, `under where the field shows (${JSON.stringify(box)} vs ${JSON.stringify(field)})`)
    await shotAround(page, "frame-login-menu", menu, "#aid-auth-widget-iFrame")
    await settled(menu)
    await menu.locator("button.row", { hasText: "alex@acme.test" }).click()
    check(!!(await until("the frame's username fills", async () => (await inner.inputValue("#account_name_text_field")) === "alex@acme.test")), "picking a login fills the frame's username box")
    check((await inner.inputValue("#password_text_field")) === "", "and not its collapsed password box")
    // The chip carries the same identity as the row picked in the top page.
    const pill = await pillOn("alex@acme.test")
    // The backing stays union-sized. Measure the visible chip in top-page coordinates.
    const pillBox = pill ? await until("the pill is drawn", async () => {
      const b = await pill.locator(".pill.ok").boundingBox()
      return b && b.width > 0 ? b : null
    }) : null
    check(!!pillBox && !!field && pillBox.y >= field.y - 2 && pillBox.y + pillBox.height <= field.y + field.height + 2, `its pill sits on the frame's field in the top page (${JSON.stringify(pillBox)})`)
    await until("the pill goes", () => !extensionFrame(page, "menu.html"), 6000)
    // Esc in the frame's field once the pick has filled it says nothing of the sign-in.
    await inner.focus("#account_name_text_field")
    await page.keyboard.press("Escape")
    // The user clicks Continue in the frame; its password box opens in the same document.
    await inner.click("#sign-in")
    check(!!(await until("the password step fills", async () => (await inner.inputValue("#password_text_field")) === "correct horse")), "the password step in the same frame fills from the login picked on the first")
    const stepPill = await pillOn("Password filled")
    check(!!stepPill && stepPill.parentFrame() === page.mainFrame(), "and its pill, in the top page, says Password filled")
    const password = await inner.locator("#password_text_field").boundingBox()
    const stepBox = stepPill ? await until("the step's pill is drawn", async () => { const b = await (await stepPill.frameElement()).boundingBox(); return b && b.width > 0 ? b : null }) : null
    check(!!stepBox && !!password && stepBox.y >= password.y - 2 && stepBox.y + stepBox.height <= password.y + password.height + 2, `on the frame's password box (${JSON.stringify(stepBox)} vs ${JSON.stringify(password)})`)
    if (stepPill && stepBox) {
      const edge = await (await stepPill.frameElement()).evaluate(el => parseFloat(getComputedStyle(el as Element).borderTopLeftRadius))
      check(Math.abs(edge - 9 * stepBox.height / 26) < 0.1, "the follow-up notice opens with the same outer curve as a folded pill")
    }
    await shotAround(page, "frame-login-pill", stepPill ?? menu, "#aid-auth-widget-iFrame")
    const frameOrigin = `http://idmsa.apple.test:${server.port}`
    check(JSON.stringify(await wants()) === JSON.stringify([`username@${frameOrigin}`, `password@${frameOrigin}`]), `one fill per step, each for the frame's own origin (${await wants()})`)
    check(!!(await fieldBox()), "the page around the frame keeps its frame")

    // Typed by hand, then Enter: the widget slides its password box open
    // below the account box and focuses it itself (App Store Connect). The
    // account box's list never stays over it; the password step's list opens
    // under the password box, narrowed to the typed username's login, and
    // follows the box when a hint pushes it down inside the frame.
    const typed = await open()
    if (typed) {
      const account = typed.locator("#account_name_text_field")
      const password = typed.locator("#password_text_field")
      const shown = typed.locator(".password .form-cell-wrapper")
      await account.click()
      const listed = await until("the menu opens", menuNow, 15_000)
      check(!!listed && (await listed.locator("button.row").count()) === 2 && !(await listed.locator("button.row", { hasText: "Acme API key" }).count()), "a login with no username isn't offered on a form with a username box")
      await account.pressSequentially("admin", { delay: 30 })
      check(!!(await until("typing in the frame puts the menu away", () => !extensionFrame(page, "menu.html"), 5000)), "typing in the frame's field puts the top page's menu away")
      await Bun.sleep(900)
      check(!extensionFrame(page, "menu.html"), "and it stays away while the user types")
      // ↓ brings the list back; Enter goes on with the form instead.
      await account.press("ArrowDown")
      check(!!(await until("↓ brings the list back", menuNow, 15_000)), "↓ in the frame's field brings its list back")
      await account.press("Enter")
      let covered = ""
      for (const end = Date.now() + 2000; Date.now() < end; await Bun.sleep(40)) {
        const m = extensionFrame(page, "menu.html")
        const [box, input, wrap] = await Promise.all([m ? m.frameElement().then((e) => e.boundingBox()).catch(() => null) : null, password.boundingBox(), shown.boundingBox()])
        // The part of the password box that shows so far: its wrapper cuts it while it opens.
        const top = Math.max(input?.y ?? 0, wrap?.y ?? 0)
        const bottom = Math.min((input?.y ?? 0) + (input?.height ?? 0), (wrap?.y ?? 0) + (wrap?.height ?? 0))
        const field = input && wrap ? { x: input.x, y: top, width: input.width, height: bottom - top } : null
        if (box && field && field.height > 8 && box.y < field.y + field.height && box.y + box.height > field.y && box.x < field.x + field.width && box.x + box.width > field.x) covered ||= JSON.stringify({ box, field })
      }
      check(!covered, `no list covers the password box as it opens below the account box${covered ? ` (${covered})` : ""}`)
      check(!!(await until("the widget focuses the password box", () => password.evaluate((el) => el === document.activeElement))), "the widget focuses its password box once open")
      const under = async (m: Frame) => {
        const [box, field] = await Promise.all([m.frameElement().then((e) => e.boundingBox()).catch(() => null), password.boundingBox()])
        return !!box && !!field && Math.abs(box.x - field.x) < 8 && box.y >= field.y + field.height && box.y < field.y + field.height + 24
      }
      // Opened by the widget's own focus right after the Enter, or asked for with ↓.
      if (!(await until("the password step's list opens", menuNow, 2000))) await password.press("ArrowDown")
      const narrowed = await until("the password menu opens", menuNow, 15_000)
      check(!!narrowed && (await narrowed.locator("button.row").count()) === 1 && ((await narrowed.locator(".row .title").textContent()) ?? "") === "admin", "a username typed by hand narrows the frame's password step to its login")
      check(!!narrowed && (await under(narrowed)), "its list opens under the password box, not over it")
      if (narrowed) await shotAround(page, "frame-login-password-step", narrowed, "#aid-auth-widget-iFrame")
      // A hint comes in above the boxes, inside the frame: only the frame sees the password box move.
      await typed.locator("h1").evaluate((el) => void ((el as HTMLElement).style.marginBottom = "54px"))
      const followed = await until("the list follows the password box", async () => {
        const m = await menuNow()
        return m && (await under(m)) ? m : null
      }, 3000)
      check(!!followed, "the list follows the password box when it moves inside the frame")
      if (followed) {
        await settled(followed)
        await followed.locator("button.row").click()
        check(!!(await until("admin's password fills", async () => (await typed.inputValue("#password_text_field")) === "hunter2")), "and picking it fills the frame's password")
      }
    }

    // A sheet over the frame that lets clicks through: the pick fills nothing.
    const covered = await open("?cover")
    if (covered) {
      const before = (await wants()).length
      await covered.click("#account_name_text_field")
      const coveredMenu = await until("the menu opens over the sheet", menuNow, 15_000)
      if (coveredMenu) {
        await settled(coveredMenu)
        await coveredMenu.locator("button.row", { hasText: "alex@acme.test" }).click()
        await until("the pill says it didn't fill", async () => (await coveredMenu.locator(".pill.failed").count().catch(() => 0)) > 0)
      }
      check((await covered.inputValue("#account_name_text_field")) === "" && (await wants()).length === before, "a frame under a sheet that lets clicks through gets nothing, and the host isn't asked")
    }

    // A login frame taller than the viewport: only part of it shows, and its field fills.
    const tall = await open("?tall")
    if (tall) {
      check(((await page.locator("#aid-auth-widget-iFrame").boundingBox())?.height ?? 0) > (page.viewportSize()?.height ?? 0), "the frame is taller than the viewport")
      await tall.click("#account_name_text_field")
      const tallMenu = await until("the menu opens for the tall frame's field", menuNow, 15_000)
      if (tallMenu) {
        await settled(tallMenu)
        await tallMenu.locator("button.row", { hasText: "admin" }).click()
        check(!!(await until("the tall frame's field fills", async () => (await tall.inputValue("#account_name_text_field")) === "admin")), "a login frame taller than the viewport fills")
      }
    }

    // Schwab's homepage: a 65 px sign-in bar frame from another host of the
    // site. The menu opens in the page, below the bar, and fills both boxes.
    await run.worker.evaluate(() => void (globalThis as unknown as { __seen: string[] }).__seen.splice(0))
    await page.goto(`http://www.schwab.test:${server.port}/schwab/`)
    const bar = await until("Schwab's sign-in bar loads", () => page.frames().find((f) => f.url().includes("/ui/host/")) ?? null)
    if (bar) {
      await until("the bar's form is found", async () => (await seen()).some((s) => /^db:page@[1-9]\d*:\/ui\/host\/$/.test(s)), 15_000)
      await bar.click("#loginIdInput")
      const schwab = await until("the menu opens for the bar's Login ID", menuNow, 15_000)
      if (schwab) {
        check(schwab.parentFrame() === page.mainFrame(), "Schwab's 65 px sign-in bar opens the menu in the top page")
        const m = await (await schwab.frameElement()).boundingBox()
        const frame = await page.locator("#schwablmslogin").boundingBox()
        check(!!m && !!frame && m.y >= frame.y + frame.height - 20 && m.height > frame.height, `below the bar, taller than the frame could hold (${JSON.stringify(m)} vs ${JSON.stringify(frame)})`)
        await shotAround(page, "frame-login-schwab", schwab, "#schwablmslogin")
        await settled(schwab)
        await schwab.locator("button.row", { hasText: "admin" }).click()
        const both = await until("both boxes fill", async () => (await bar.inputValue("#loginIdInput")) === "admin" && (await bar.inputValue("#passwordInput")) === "hunter2")
        check(!!both, "the pick fills the bar's Login ID and password")
      }
    }

    // A frame on another site, one of the site inside a frame on another
    // site, and sandboxed frames (keeping their origin or not, or inside a
    // sandboxed frame of the site): no menu.
    for (const [query, what] of [
      ["?frame=idmsa.evilpay.test", "a cross-site frame"],
      ["?via=shell.evilpay.test", "a same-site frame inside a cross-site frame"],
      ["?sandbox=allow-scripts allow-same-origin allow-forms", "a sandboxed same-site frame that keeps its origin"],
      ["?sandbox=allow-scripts allow-forms", "a sandboxed same-site frame with an opaque origin"],
      ["?via=shell.apple.test&sandbox=allow-scripts allow-same-origin", "a same-site frame inside a sandboxed same-site frame"],
      ["?via=shell.apple.test&csp", "a same-site frame inside a same-site frame its CSP header sandboxes"],
    ]) {
      const other = await open(query, false)
      if (!other) continue
      await other.click("#account_name_text_field")
      await Bun.sleep(2500)
      check(!extensionFrame(page, "menu.html"), `${what} gets no menu`)
    }

    // Stop the actual worker, leaving the widget's content script alive.
    // Popup Fill must rediscover both steps with no in-memory page reports.
    const fresh = await open()
    if (fresh) {
      const cdp = await run.context.newCDPSession(page)
      let version = ""
      cdp.on("ServiceWorker.workerVersionUpdated", ({ versions }) => {
        for (const v of versions) if (v.scriptURL.startsWith(`chrome-extension://${ID}/`) && v.runningStatus === "running") version = v.versionId
      })
      await cdp.send("ServiceWorker.enable")
      for (const step of ["email", "password"]) {
        if (step === "password") {
          // A script opens the next step: no trusted submit to authorize an automatic fill.
          await fresh.evaluate(() => document.getElementById("sign-in")!.click())
          await fresh.locator("#password_text_field").waitFor({ state: "visible" })
          // Let the 300ms height transition finish before popup() opens another tab and throttles this frame.
          await until("the expanded password wrapper finishes opening", () => fresh.evaluate(() => (document.querySelector(".password .form-cell-wrapper")?.getBoundingClientRect().height ?? 0) >= 59))
          await until("the expanded password step is focused", () => fresh.evaluate(() => document.activeElement?.id === "password_text_field"))
          // The menu is left open in the top page, with no Esc: the popup's Fill closes Deadbolt's own surface (see db:hold).
          await fresh.click("#password_text_field")
          await until("the password menu is open for the popup's Fill", () => extensionFrame(page, "menu.html") ?? null)
        }
        await until("the worker version is known", () => version || null)
        await run.worker.evaluate(() => { (globalThis as unknown as { __popupWake?: boolean }).__popupWake = true })
        const stopping = version
        version = ""
        await cdp.send("ServiceWorker.stopWorker", { versionId: stopping })
        const p = await popup(run, `${top}/apple/login`)
        const restarted = await until("the restarted worker target is ready", async () => {
          const worker = run.context.serviceWorkers().filter((w) => w.url().startsWith(`chrome-extension://${ID}/`)).at(-1)
          return worker && version && await worker.evaluate(() => (globalThis as unknown as { __popupWake?: boolean }).__popupWake !== true).catch(() => false) ? worker : null
        })
        if (!restarted) return
        run.worker = restarted
        check(await run.worker.evaluate(() => (globalThis as unknown as { __popupWake?: boolean }).__popupWake !== true), `the ${step} step starts with a fresh worker global`)
        const fill = p.locator("button", { hasText: "Fill" }).first()
        await fill.waitFor()
        // A real toolbar popup leaves its tab visible; a hidden one gets no visibility readings in time (headless Linux).
        await page.bringToFront()
        await fill.evaluate((el) => (el as HTMLButtonElement).click())
        await until(`popup Fill answers on the ${step} step after a worker restart`, async () => p.isClosed() || await p.locator("#error").isVisible().catch(() => false))
        const said = p.isClosed() ? "" : await p.locator("#error").textContent().catch(() => "")
        check((await fresh.inputValue("#account_name_text_field")) === "alex@acme.test", `popup Fill rediscovers the floating-label iframe's ${step} step after a worker restart (${said || "filled"})`)
        check((await fresh.inputValue("#password_text_field")) === (step === "email" ? "" : "correct horse"), `popup Fill ${step === "email" ? "leaves the collapsed password empty" : "fills the expanded floating-label password"}`)
        if (!p.isClosed()) await p.close()
      }
      await cdp.detach()
    }
  } catch (err) {
    check(false, `frameLogins threw: ${(err as Error).message.split("\n")[0]}`)
    await diagnose(run, page, "frameLogins")
  } finally {
    await close(run)
  }
}

/**
 * App Store Connect as it really is around Apple's widget: something else in
 * the top page's top layer (another extension's toast, a page's popover), a
 * login saved for apple.com, and a page whose only sign-in is the frame's.
 * Anything at all in the top layer makes Chromium's visibility reading of
 * every frame say "not visible": one far from the field must not stop the
 * pick, and one over it still must, with its pill saying so in full. The
 * field's keyhole opens and puts away the list, the rows carry the bundled
 * brand mark with site icons off, and the corner offer fills the frame.
 */
async function appleWidget(scheme: "light" | "dark" = "light") {
  const top = `http://appstoreconnect.apple.test:${server.port}`
  const widget = (page: Page) => page.frames().find((f) => f.url().includes("/appleauth/auth/signin")) ?? null
  const menus = (page: Page) => page.frames().filter((f) => f.url().startsWith(`chrome-extension://${ID}/menu.html`))
  /** The list under the frame's field (not the corner offer). */
  const list = async (page: Page) => {
    for (const m of menus(page)) {
      const b = await m.frameElement().then((e) => e.boundingBox()).catch(() => null)
      if (b && b.y > 200 && (await m.locator("button.row").count()) > 0) return m
    }
    return null
  }
  const open = async (page: Page, run: Run) => {
    await run.worker.evaluate(() => void (globalThis as unknown as { __seen: string[] }).__seen.splice(0))
    await page.goto(`${top}/apple/login`)
    const inner = await until("the sign-in frame loads", () => widget(page))
    if (inner) await until("the frame's form is found", async () => (await run.worker.evaluate(() => (globalThis as unknown as { __seen: string[] }).__seen)).some((s) => /^db:page@[1-9]\d*:\/appleauth\/auth\/signin$/.test(s)), 15_000)
    return inner
  }
  /** A popover of the page's own in the top layer, at `box` in the top page. */
  const popover = (page: Page, box: number[]) =>
    page.evaluate(([x, y, w, h]) => {
      const el = document.createElement("x-toast")
      el.setAttribute("popover", "manual")
      el.style.cssText = `border:0;padding:0;margin:0;position:fixed;inset:auto;left:${x}px;top:${y}px;width:${w}px;height:${h}px;background:#1a8cff;border-radius:6px`
      document.documentElement.append(el)
      ;(el as HTMLElement & { showPopover(): void }).showPopover()
    }, box)
  /** The keyhole's host in the frame: fixed, just under the menu's z-index. */
  const keyhole = (inner: Frame) =>
    inner.evaluate(() => {
      for (const el of Array.from(document.documentElement.children)) {
        const s = getComputedStyle(el)
        if (s.position === "fixed" && s.zIndex === "2147483646" && s.display !== "none") {
          const r = el.getBoundingClientRect()
          return r.width > 0 ? { x: r.left + r.width / 2, y: r.top + r.height / 2, width: r.width } : null
        }
      }
      return null
    })
  const run = await launch({ scheme, saved: "https://apple.com" })
  const page = await run.context.newPage()
  try {
    // A toast far from the field, in the top layer: the pick still fills.
    let inner = await open(page, run)
    if (!inner) return
    await popover(page, [8, 8, 40, 40])
    await inner.click("#account_name_text_field")
    const menu = await until("the menu opens with a toast in the top layer", () => list(page), 15_000)
    if (!menu) return void (await diagnose(run, page, "appleWidget"))
    // Site icons are off (the default): the login saved for apple.com still shows Apple's bundled mark.
    const tile = menu.locator("button.row", { hasText: "alex@acme.test" }).locator(".avatar")
    check(!!(await until("the row's brand mark draws", async () => (await tile.getAttribute("class"))?.includes("resolved") && (await tile.locator("canvas.site-icon").count()) > 0, 5000)), "with site icons off, a login saved for apple.com carries the bundled Apple mark")
    await settled(menu)
    await menu.locator("button.row", { hasText: "alex@acme.test" }).click()
    check(!!(await until("the frame's username fills", async () => (await inner!.inputValue("#account_name_text_field")) === "alex@acme.test")), "an unrelated popover in the top layer, far from the field, doesn't stop the pick")

    // The keyhole: on the focused field, it opens the list and puts it away, and the field keeps focus.
    inner = await open(page, run)
    if (!inner) return
    await inner.click("#account_name_text_field")
    const opened = await until("the menu opens", () => list(page), 15_000)
    const hole = await until("the keyhole shows on the focused field", () => keyhole(inner!), 5000)
    const field = await inner.locator("#account_name_text_field").boundingBox()
    const frameAt = await page.locator("#aid-auth-widget-iFrame").boundingBox()
    check(!!hole && !!field && !!frameAt && hole.x + frameAt.x > field.x + field.width - 40 && hole.x + frameAt.x < field.x + field.width, `a keyhole shows at the right end of the focused login field (${JSON.stringify(hole)})`)
    if (opened && hole && frameAt) {
      await settled(opened)
      await page.mouse.click(frameAt.x + hole.x, frameAt.y + hole.y)
      check(!!(await until("the keyhole puts the list away", async () => !(await list(page)), 4000)), "pressing the keyhole puts the open list away")
      await page.mouse.click(frameAt.x + hole.x, frameAt.y + hole.y)
      check(!!(await until("the keyhole brings the list back", () => list(page), 6000)), "and pressing it again brings it back")
      check(await inner.evaluate(() => document.activeElement?.id === "account_name_text_field"), "the field keeps focus through both presses")
      await shotAround(page, "apple-widget-keyhole", (await list(page)) ?? opened, "#aid-auth-widget-iFrame")
    }

    // A single tiny trailing top-layer badge (e.g. another extension's inline field icon during migration) still fills.
    inner = await open(page, run)
    if (!inner) return
    const badgeAt = await inner.locator("#account_name_text_field").boundingBox()
    if (badgeAt) await popover(page, [badgeAt.x + badgeAt.width - 58, badgeAt.y + Math.round((badgeAt.height - 22) / 2), 44, 22])
    await inner.click("#account_name_text_field")
    const badged = await until("the menu opens with a tiny trailing badge", () => list(page), 15_000)
    if (badged) {
      await settled(badged)
      await badged.locator("button.row", { hasText: "alex@acme.test" }).click()
      check(!!(await until("the frame's username fills past a tiny trailing badge", async () => (await inner!.inputValue("#account_name_text_field")) === "alex@acme.test")), "a single compact trailing badge at the field's far right end doesn't stop the pick")
    }

    // A popover over the field's right end, in the top layer: nothing fills, and the pill says so in full.
    inner = await open(page, run)
    if (!inner) return
    const at = await inner.locator("#account_name_text_field").boundingBox()
    if (at) await popover(page, [at.x + at.width - 110, at.y + 8, 96, at.height - 16])
    await inner.click("#account_name_text_field")
    const covered = await until("the menu opens over the covered field", () => list(page), 15_000)
    if (covered) {
      await settled(covered)
      await covered.locator("button.row", { hasText: "alex@acme.test" }).click()
      const failed = await until("the pill says it didn't fill", async () => {
        for (const m of menus(page)) if ((await m.locator(".pill.failed").count().catch(() => 0)) > 0) return m
        return null
      }, 8000)
      check((await inner.inputValue("#account_name_text_field")) === "", "a popover over the field, in the top layer, still stops the pick")
      if (failed) {
        const fits = await until("the failure pill is laid out in full", async () => {
          const host = await failed.frameElement().then((e) => e.boundingBox()).catch(() => null)
          const label = await failed.locator(".pill.failed").evaluate((el) => ({ scroll: el.scrollWidth, client: el.clientWidth, text: el.textContent ?? "" })).catch(() => null)
          return host && label && host.width >= 100 && label.scroll <= label.client + 1 && label.text.includes("Failed") ? { host, label } : null
        }, 5000)
        check(!!fits, `its pill says "Failed" without being cut off (${JSON.stringify(fits)})`)
      }
    }
  } catch (err) {
    check(false, `appleWidget threw: ${(err as Error).message.split("\n")[0]}`)
    await diagnose(run, page, "appleWidget")
  } finally {
    await close(run)
  }

  // The corner offer, on a verified login frame with a matching saved URL: fills and auto-submits both steps.
  const offerRun = await launch({ scheme, saved: "https://apple.com", offerToSignIn: true })
  const offerPage = await offerRun.context.newPage()
  try {
    await offerPage.goto(`${top}/apple/login`)
    await until("the host connects", async () => (await hostLog(offerRun)).some((r) => r.type === "hello"), 10_000)
    await Bun.sleep(500)
    await forgetSignIns(offerRun)
    const inner = await open(offerPage, offerRun)
    if (!inner) return
    const offer = await until("the corner offer for the frame's sign-in", async () => {
      for (const m of menus(offerPage)) if ((await m.locator(".universal button.row").count()) > 0) return m
      return null
    }, 15_000)
    if (!offer) return void (await diagnose(offerRun, offerPage, "appleWidget corner offer"))
    const offerRow = { title: (await offer.locator("button.row .title").first().textContent()) ?? "", sub: (await offer.locator("button.row .sub").first().textContent()) ?? "" }
    check(offerRow.title === "alex@acme.test" && !/Fill only|Fills and submits|Sign in as/.test(offerRow.sub), `the corner offer leads its row with the account, and a qualifying framed sign-in says no more (${JSON.stringify(offerRow)})`)
    await settled(offer)
    // Motion lint: report events synchronously out of the page/iframe so navigation never drops a late glitch.
    let visibleSeen = false
    let dropouts = 0
    let extraPill = false
    let badRing = false
    let multiBadge = false
    const onConsole = (msg: { text(): string }) => {
      const t = msg.text()
      if (t === "__db_motion:seen") visibleSeen = true
      else if (t === "__db_motion:dropout") dropouts++
      else if (t === "__db_motion:extrapill") extraPill = true
      else if (t === "__db_motion:badring") badRing = true
      else if (t === "__db_motion:multibadge") multiBadge = true
    }
    offerPage.on("console", onConsole)
    await offerPage.evaluate(() => {
      const first = document.querySelector<HTMLElement>('[popover="manual"]')
      let seen = false
      let wasVisible = false
      let flaggedExtra = false
      const step = () => {
        const all = document.querySelectorAll<HTMLElement>('[popover="manual"]')
        if (!flaggedExtra && (all.length > 1 || (all.length === 1 && first && all[0] !== first))) {
          flaggedExtra = true
          console.debug("__db_motion:extrapill")
        }
        if (first?.isConnected) {
          const vis = first.matches(":popover-open") && getComputedStyle(first).display !== "none"
          if (vis) {
            if (!seen) { seen = true; console.debug("__db_motion:seen") }
            else if (!wasVisible) console.debug("__db_motion:dropout")
          }
          wasVisible = vis
        }
        requestAnimationFrame(step)
      }
      step()
    })
    await offer.evaluate(() => {
      let reportedRing = false
      let reportedBadge = false
      const watch = () => {
        if (!reportedRing) {
          const svg = document.querySelector<SVGSVGElement>(".ring svg")
          if (svg) {
            const r = svg.getBoundingClientRect()
            const vb = (svg.getAttribute("viewBox") ?? "").split(" ").map(Number)
            if ((r.width > 0 && (r.width < 10 || r.height < 10)) || (vb.length === 4 && (vb[2] < 10 || vb[3] < 10))) {
              reportedRing = true
              console.debug("__db_motion:badring")
            }
          }
        }
        if (!reportedBadge && document.querySelectorAll(".pill-badge").length > 1) {
          reportedBadge = true
          console.debug("__db_motion:multibadge")
        }
        requestAnimationFrame(watch)
      }
      watch()
    })
    await offer.locator("button.row").first().click()
    const done = await until("the corner pick completes the 2-step framed sign-in", async () => offerPage.url().includes("/apple/apps?u=alex%40acme.test"), 10_000)
    offerPage.off("console", onConsole)
    check(!!done, "picking in the corner offer auto-submits email, fills password, and signs in")
    check(visibleSeen, "corner-offer host was observed visible before pick")
    check(dropouts === 0, `corner-offer framed 2-step fill had zero pill blink-outs (saw ${dropouts})`)
    check(!extraPill, "corner-offer 2-step flow stayed in a single pill host with no competing notice pill")
    check(!badRing, "corner-offer pill never mounted a degenerate <10px ring SVG")
    check(!multiBadge, "corner-offer pill rendered at most one green check badge")
  } catch (err) {
    check(false, `appleWidget corner offer threw: ${(err as Error).message.split("\n")[0]}`)
    await diagnose(offerRun, offerPage, "appleWidget corner offer")
  } finally {
    await close(offerRun)
  }

  // With a login saved only for an unrelated subdomain, the corner offer stays fills-only and submits nothing.
  const fillsRun = await launch({ scheme, saved: "https://unrelated.apple.test", offerToSignIn: true })
  const fillsPage = await fillsRun.context.newPage()
  try {
    await fillsPage.goto(`${top}/apple/login`)
    await until("the host connects", async () => (await hostLog(fillsRun)).some((r) => r.type === "hello"), 10_000)
    await Bun.sleep(500)
    await forgetSignIns(fillsRun)
    const inner = await open(fillsPage, fillsRun)
    if (!inner) return
    const offer = await until("the fills-only corner offer for an unrelated subdomain", async () => {
      for (const m of menus(fillsPage)) if ((await m.locator(".universal button.row").count()) > 0) return m
      return null
    }, 15_000)
    if (!offer) return void (await diagnose(fillsRun, fillsPage, "appleWidget fills-only offer"))
    const fillsSub = (await offer.locator("button.row .verb").first().textContent()) ?? ""
    check(fillsSub.startsWith("Fill only"), `a mismatched subdomain keeps the corner offer fills-only, and its row says so (${fillsSub})`)
    await settled(offer)
    await offer.locator("button.row").first().click()
    check(!!(await until("the fills-only pick fills the frame", async () => (await inner.inputValue("#account_name_text_field")) === "alex@acme.test")), "picking fills the frame's username")
    await Bun.sleep(1200)
    check(fillsPage.url().includes("/apple/login") && (await inner.inputValue("#password_text_field")) === "", "and submits nothing for an unrelated subdomain")
  } catch (err) {
    check(false, `appleWidget fills-only offer threw: ${(err as Error).message.split("\n")[0]}`)
    await diagnose(fillsRun, fillsPage, "appleWidget fills-only offer")
  } finally {
    await close(fillsRun)
  }
}

/** The rings Deadbolt draws (closed shadow roots on elements of its own): how many show, and where. */
const rings = (page: Page) =>
  page.evaluate(() => [...document.documentElement.children].filter((el) => el.nodeName === "DIV" && (el as HTMLElement).style.inset === "0px" && el.shadowRoot === null).length)

/**
 * "Sign in with Google": the menu shows the login as that, picking it rings
 * the site's own button (nothing filled, nothing clicked), and on Google's
 * account chooser the linked account's tile is ringed.
 */
async function signInWith(scheme: Scheme) {
  const run = await launch({ scheme, signIn: true })
  const page = await run.context.newPage()
  try {
    await page.goto(`http://www.acme.test:${server.port}/social`)
    const menu = await menuOn(page)
    if (!menu) return void (await diagnose(run, page, "sign in with"))
    const row = menu.locator("button.row", { hasText: "Sign in with Google" })
    check((await row.count()) === 1 && ((await row.locator(".title").textContent()) ?? "") === "alex@gmail.com", "the menu shows the login as Sign in with Google · its account")
    check((await menu.locator("button.row", { hasText: "Acme admin" }).count()) === 1, "beside the site's password logins")
    await shotAround(page, `signin-menu-${scheme}`, menu, "#email")
    await settled(menu)
    await row.click()
    check(!!(await until("the menu goes", () => !extensionFrame(page, "menu.html"), 5000)), "picking it puts the menu away")
    check(!!(await until("a ring shows", async () => (await rings(page)) === 1, 5000)), "and rings the site's Continue with Google button")
    await Bun.sleep(600)
    const button = await page.locator("#google").boundingBox()
    if (stills && button) await page.screenshot({ path: join(stills, `signin-ring-${scheme}.png`), clip: { x: Math.max(0, button.x - 60), y: Math.max(0, button.y - 70), width: button.width + 120, height: button.height + 120 } })
    await Bun.sleep(1000)
    check(new URL(page.url()).pathname === "/social", "nothing clicks it for the user")
    check((await page.inputValue("#email")) === "" && (await page.inputValue("#password")) === "", "and nothing is filled")
    await page.click("#google")
    await page.waitForURL("http://accounts.google.test:*/o/oauth2/chooser*")
    check(!!(await until("the chooser's tile is ringed", async () => (await rings(page)) === 1, 6000)), "on Google's chooser, a ring shows")
    await Bun.sleep(600)
    const tile = await page.locator('[data-identifier="alex@gmail.com"]').boundingBox()
    if (stills && tile) await page.screenshot({ path: join(stills, `signin-chooser-${scheme}.png`), clip: { x: Math.max(0, tile.x - 40), y: Math.max(0, tile.y - 60), width: tile.width + 80, height: tile.height + 100 } })
    await Bun.sleep(1200)
    check(new URL(page.url()).pathname === "/o/oauth2/chooser", "and nothing picks the account for the user")
    check(!(await hostLog(run)).some((r) => r.type === "fill"), "no fill anywhere")
    await page.click('[data-identifier="alex@gmail.com"]')
    await page.waitForURL("**/social/done**")
    check((await rings(page)) === 0, "back on the site, nothing is pointed at")
  } catch (err) {
    check(false, `sign in with threw: ${(err as Error).message.split("\n")[0]}`)
    await diagnose(run, page, "sign in with")
  } finally {
    await close(run)
  }
}

/** Typing narrows the menu, and a login typed by hand puts it away for the rest of the form. */
async function narrowing() {
  const run = await launch()
  const page = await run.context.newPage()
  try {
    await page.goto(`${site}/login?next=home`)
    const menu = await menuOn(page)
    if (!menu) return void (await diagnose(run, page, "narrowing"))
    const shown = () => menu.locator("button.row:not([hidden]):not(.leaving)")
    const height = async () => (await (await menu.frameElement()).boundingBox())?.height ?? 0
    const tall = await height()
    await page.keyboard.type("x")
    check(!!(await until("typing narrows the list", async () => (await shown().count()) === 1)), "typing in the field narrows the menu to the logins that match")
    check(((await shown().locator(".title").textContent()) ?? "") === "alex@acme.test", "to the one that matches")
    check(!!(await until("the menu shrinks to fit", async () => (await height()) < tall - 30)), "and the menu shrinks to fit")
    await page.keyboard.type("z")
    check(!!(await until("nothing matches: the menu goes", () => !extensionFrame(page, "menu.html"), 5000)), "when nothing matches, the menu goes by itself")
    await page.click("#password")
    await Bun.sleep(1500)
    check(!extensionFrame(page, "menu.html"), "and the rest of the form, typed by hand, gets no menu on click")
    await page.keyboard.press("ArrowDown")
    check(!!(await until("↓ still asks for it", () => extensionFrame(page, "menu.html"))), "↓ still brings it")
    await page.keyboard.press("Escape")
    // Clearing the identifier starts over; a password typed by hand puts the menu away.
    await page.click("#email")
    await until("a second click on the field brings the menu back", () => extensionFrame(page, "menu.html"))
    await page.keyboard.press("Escape")
    await page.keyboard.press("ControlOrMeta+a")
    await page.keyboard.press("Backspace")
    await page.click("#password")
    check(!!(await until("with the identifier cleared, the password field gets its menu again", () => extensionFrame(page, "menu.html"))), "clearing the identifier brings the menu back to the form")
    await Bun.sleep(700)
    await page.keyboard.type("x")
    check(!!(await until("typing a password puts the menu away", () => !extensionFrame(page, "menu.html"), 5000)), "typing a password by hand puts the menu away")
    check((await fillCount(run)) === 0, "and nothing was filled")
  } catch (err) {
    check(false, `narrowing threw: ${(err as Error).message.split("\n")[0]}`)
    await diagnose(run, page, "narrowing")
  } finally {
    await close(run)
  }
}

/**
 * Google's password step names the account it's for itself: the menu on its
 * password field narrows to that login, only on accounts.google.com (here
 * its e2e alias), and shows the whole list when no login matches. The same
 * page anywhere else narrows nothing.
 */
async function googleAccount() {
  const run = await launch({ google: true })
  const page = await run.context.newPage()
  const rows = async (path: string) => {
    await page.goto(path)
    const menu = await menuOn(page, 'input[name="Passwd"]')
    return menu ? ((await menu.locator("button.row .title").allTextContents()) ?? []).map((t) => t.trim()) : null
  }
  try {
    const google = `http://accounts.google.test:${server.port}/v3/signin/challenge/pwd`
    const chip = await rows(`${google}?as=jordan@example.com&hidden=`)
    check(JSON.stringify(chip) === JSON.stringify(["jordan@example.com"]), `on Google's password step, the menu lists only the login for the account shown (${JSON.stringify(chip)})`)
    const first = await rows(`${google}?as=jordan@example.com&hidden=alex@gmail.com`)
    check(JSON.stringify(first) === JSON.stringify(["jordan@example.com"]), `the chip the user sees comes before the hidden box (${JSON.stringify(first)})`)
    const hidden = await rows(`${google}?as=jordan@example.com&hidden=alex@gmail.com&nochip`)
    check(JSON.stringify(hidden) === JSON.stringify(["alex@gmail.com"]), `with no chip, the hidden username box names it, with no <form> around it (${JSON.stringify(hidden)})`)
    const none = await rows(`${google}?as=nobody@example.com`)
    check(none?.length === 3, `an account no login has shows the whole list (${JSON.stringify(none)})`)
    const elsewhere = await rows(`http://www.acme.test:${server.port}/v3/signin/challenge/pwd?as=jordan@example.com`)
    check(elsewhere?.length === 3, `the same page on another host narrows nothing (${JSON.stringify(elsewhere)})`)
    check((await fillCount(run)) === 0, "and nothing was filled")
  } catch (err) {
    check(false, `google account threw: ${(err as Error).message.split("\n")[0]}`)
    await diagnose(run, page, "google account")
  } finally {
    await close(run)
  }
}

/**
 * The save offer sits in the top right corner as a compact card, even over a
 * site's own header; it opens on approach and closes after, and a click in
 * the page shrinks it to a dot that reopens it.
 */
async function corner() {
  const run = await launch()
  const page = await run.context.newPage()
  try {
    await signIn(run, page, "/outcome/login?to=/outcome/header", "header@acme.test", "header password")
    const surface = await saveSurface(page)
    if (!surface) return void (await diagnose(run, page, "corner"))
    await Bun.sleep(700)
    const compact = await frameBox(surface)
    const view = page.viewportSize() ?? { width: 900, height: 640 }
    const inCorner = (b: typeof compact) => Math.abs(b.x + b.width - (view.width - 12)) <= 1.5 && Math.abs(b.y - 12) <= 1.5
    check(inCorner(compact) && compact.height === 85 && compact.width === 320, `the offer shows the account in the top right corner (${JSON.stringify(compact)})`)
    await surface.locator(".offer-row").hover()
    const open = await until("it opens down without moving the primary", async () => {
      const b = await frameBox(surface)
      return b.height > compact.height + 24 && b.width === compact.width ? b : null
    })
    check(!!open && inCorner(open), `it opens on approach, from the corner (${JSON.stringify(open)})`)
    await page.mouse.move(80, 520)
    check(!!(await until("leaving closes it again", async () => (await frameBox(surface)).height <= compact.height, 3000)), "moving away closes it again")
    await page.mouse.click(80, 520)
    const dot = await until("a click in the page shrinks it to a dot", async () => {
      const b = await frameBox(surface)
      return b.width <= 30 && b.height <= 30 ? b : null
    }, 3000)
    check(!!dot && inCorner(dot), `a click in the page shrinks it to a dot in the corner (${JSON.stringify(dot)})`)
    check((await badge(run)) === "1", "and the toolbar keeps it")
    // Onto the dot, from the page, as a hand would.
    await page.mouse.move(dot!.x - 40, dot!.y + 40)
    await page.mouse.move(dot!.x + dot!.width / 2, dot!.y + dot!.height / 2, { steps: 6 })
    check(!!(await until("hovering the dot brings the card back", async () => (await frameBox(surface)).width > 100, 3000)), "hovering the dot brings the card back")
    // Save straight from the card, without waiting for it to open.
    {
      await Bun.sleep(1200)
      const b = await surface.locator(".offer-row .btn.primary").boundingBox()
      await page.mouse.click(b!.x + b!.width / 2, b!.y + b!.height / 2)
      check(!!(await until("Save from the compact card saves", async () => (await hostLog(run)).some((r) => r.type === "save"))), "Save straight from the compact card saves")
      await until("the saved pill goes", () => !extensionFrame(page, "menu.html"), 6000)
    }
  } catch (err) {
    check(false, `corner threw: ${(err as Error).message.split("\n")[0]}`)
    await diagnose(run, page, "corner")
  } finally {
    await close(run)
  }
}

/**
 * The corner sign-in offer is a card in the top right corner: the band
 * (Deadbolt, the site, and a trailing ×) over every login
 * up front, in two rows' room. The × lights with the pointer on it while the band keeps its
 * words, and nothing grows. The pointer leaving for the page, which the
 * frame itself never hears of, puts the × out and the rows quiet. The ×
 * waits out the dwell as a pick does, then puts the offer away for this
 * page load; a reload brings it back. A pick folds into a pill with no
 * ring, and its check pops onto the tile.
 */
async function signInOffer() {
  const run = await launch({ universal: "both", offerToSignIn: true })
  const page = await run.context.newPage()
  const offer = () => until("the corner sign-in offer", async () => {
    const f = extensionFrame(page, "menu.html")
    return f && (await f.locator(".universal button.row").count()) ? f : null
  })
  const caption = async (f: Frame) => (await f.locator("#site").textContent())?.trim() ?? ""
  const centreX = async (f: Frame, selector: string) => {
    const b = await f.locator(selector).boundingBox()
    return b ? b.x + b.width / 2 : NaN
  }
  try {
    // The host connects on first use, and a page asks about its sign-in once: let the host
    // connect first, so that one check isn't answered "retry" (see content.ts askAboutSignIn).
    await page.goto(`${site}/login`)
    await until("the host connects", async () => (await hostLog(run)).some((r) => r.type === "hello"), 10_000)
    await Bun.sleep(500)
    await forgetSignIns(run)
    await page.goto(`${site}/login`)
    const menu = await offer()
    if (!menu) return void (await diagnose(run, page, "sign-in offer"))
    await settled(menu)
    const view = page.viewportSize() ?? { width: 900, height: 640 }
    const inCorner = (b: { x: number; y: number; width: number }) => Math.abs(b.x + b.width - (view.width - 12)) <= 1.5 && Math.abs(b.y - 12) <= 1.5
    const rest = await frameBox(menu)
    check(inCorner(rest) && rest.width === 300 && rest.height === 133 && (await menu.locator("button.row").count()) >= 2, `at rest it's the card round its logins, two rows' room, in the top right corner (${JSON.stringify(rest)})`)
    check((await (await menu.frameElement()).evaluate((el) => getComputedStyle(el as Element).borderRadius)) === "14px", "with the card's corners")
    check((await menu.locator(".band .brand").innerText()).trim() === "Deadbolt" && (await caption(menu)) === "localhost", "its band says Deadbolt and names the site")
    const x = menu.locator(".band .signin-dismiss")
    check((await x.count()) === 1 && (await x.locator("svg").count()) === 1 && (await x.innerText()).trim() === "" && (await x.getAttribute("aria-label")) === "Dismiss", "the band ends in a drawn ×, named Dismiss")
    const cross = await centreX(menu, ".signin-dismiss")
    check((await menu.locator("button.row:first-child .verb").innerText()) === "Sign in" && Math.abs(rest.x + rest.width - cross - 21) < 0.5, `explicit sign-in action, dismiss 21 px in (${cross})`)
    await shotAround(page, "signin-offer-rest", menu)

    // The × lights, and nothing else moves: the band still names the site.
    const at = (await x.boundingBox())!
    await page.mouse.move(at.x - 60, at.y + 70)
    await page.mouse.move(at.x - 40, at.y + 45, { steps: 3 })
    check(!!(await until("the row lights", () => menu.locator("#highlight").isVisible(), 2000)), "the pointer crossing the row lights it")
    await page.mouse.move(at.x + at.width / 2, at.y + at.height / 2, { steps: 5 })
    check(!!(await until("the × lights", async () => (await menu.locator(".signin-dismiss.over").count()) === 1, 3000)) && (await caption(menu)) === "localhost", "with the pointer on it the × lights, and the band still names the site")
    await Bun.sleep(700)
    check(JSON.stringify(await frameBox(menu)) === JSON.stringify(rest), "and the frame doesn't move")
    check(await menu.locator("#highlight").isHidden(), "the row the pointer crossed on its way goes quiet again")
    await shotAround(page, "signin-offer-dismiss-over", menu)
    // Straight out into the page: the frame hears nothing of it.
    await page.mouse.move(80, 520, { steps: 2 })
    check(!!(await until("the × goes out", async () => (await menu.locator(".signin-dismiss.over").count()) === 0, 3000)) && (await caption(menu)) === "localhost", "the pointer leaving for the page puts the × out")

    // Every login is up front: the second row lights under the pointer, and the frame doesn't grow.
    const second = (await menu.locator("button.row").nth(1).boundingBox())!
    await page.mouse.move(second.x + 60, second.y + second.height / 2, { steps: 4 })
    await page.mouse.move(second.x + 90, second.y + second.height / 2 + 1, { steps: 4 })
    check(!!(await until("the second row lights", async () => (await menu.locator("button.row.active").getAttribute("id")) === "row-1" && (await menu.locator("#highlight").isVisible()), 2000)), "the pointer on the second login lights it, with nothing to open first")
    check(JSON.stringify(await frameBox(menu)) === JSON.stringify(rest) && (await menu.locator(".more").count()) === 0, "and the frame holds its size")
    await page.mouse.move(80, 520, { steps: 2 })
    check(!!(await until("the rows go quiet", () => menu.locator("#highlight").isHidden(), 3000)), "the pointer leaving for the page puts the rows quiet")
    check((await caption(menu)) === "localhost" && (await menu.locator(".band .signin-dismiss").count()) === 1, "with the band as it was")

    // After the dwell, the × puts it away for this page load.
    await settled(menu)
    await page.mouse.move(at.x + at.width / 2, at.y + at.height / 2, { steps: 5 })
    await Bun.sleep(150)
    await page.mouse.down()
    await page.mouse.up()
    check(!!(await until("the × puts the offer away", () => !extensionFrame(page, "menu.html"), 5000)), "after the dwell, the × puts the offer away, even right after it lit")
    // No cooldown: reloading the page brings it back.
    await page.reload()
    const back = await offer()
    check(!!back && (await caption(back)) === "localhost", "and reloading the page brings it back")
    // The × right as the offer came in is refused, as a pick is.
    if (back) {
      const bx = (await back.locator(".signin-dismiss").boundingBox())!
      await page.mouse.move(bx.x + bx.width / 2, bx.y + bx.height / 2, { steps: 2 })
      await page.mouse.down()
      await page.mouse.up()
      await Bun.sleep(900)
      check(!!extensionFrame(page, "menu.html") && (await caption(back)) === "localhost", "the × right as the offer came in is refused: the offer stays")
    }

    // A pick folds into a pill: its tile and name, then the check on its tile. No ring.
    await forgetSignIns(run)
    await page.goto(`${site}/login`)
    const again = await offer()
    if (!again) return void (await diagnose(run, page, "sign-in offer again"))
    await settled(again)
    const fills = await fillCount(run)
    const row = (await again.locator("button.row").first().boundingBox())!
    // Every state the pill goes through, as it changes: the landed pill may rest only a frame or two before its check pops on.
    type PillState = { pill: string; rings: number; badges: number; marks: number; width: number }
    await again.evaluate(() => {
      const w = window as unknown as { __pill: PillState[] }
      w.__pill = []
      const note = () => {
        const el = document.querySelector<HTMLElement>(".pill")
        const pill = el?.className ?? ""
        const rings = document.querySelectorAll(".ring, .ring-track, .ring-comet").length
        const badges = document.querySelectorAll(".pill .avatar .pill-badge").length
        const marks = document.querySelectorAll(".pill-mark").length
        const width = el && !el.classList.contains("waiting") ? Math.round(el.getBoundingClientRect().width) : 0
        const last = w.__pill.at(-1)
        if (!last || last.pill !== pill || last.rings !== rings || last.badges !== badges || last.marks !== marks || last.width !== width) w.__pill.push({ pill, rings, badges, marks, width })
      }
      new MutationObserver(note).observe(document.body, { subtree: true, childList: true, attributes: true, attributeFilter: ["class"] })
      note()
    })
    await page.mouse.click(row.x + 120, row.y + row.height / 2)
    let seen: PillState[] = []
    const end = Date.now() + 5000
    while (Date.now() < end && extensionFrame(page, "menu.html")) {
      const s = await again.evaluate(() => (window as unknown as { __pill: PillState[] }).__pill).catch(() => null)
      if (s) seen = s
      await Bun.sleep(30)
    }
    const firstPlain = seen.findIndex((s) => s.pill === "pill" || s.pill === "pill corner")
    const firstOk = seen.findIndex((s) => /^pill\b.*\bok\b/.test(s.pill))
    // Even a fast answer waits out the fold: the pill lands first, then its check pops onto the tile.
    check(firstPlain !== -1 && firstOk > firstPlain, `the pick folds into a pill before its check comes (${[...new Set(seen.map((s) => s.pill || "none yet"))].join(" → ")})`)
    check(firstOk !== -1 && seen.slice(firstOk).some((s) => s.badges > 0) && seen.every((s) => s.marks === 0), "its check is a badge on the tile, with no check at the pill's end")
    // The pill never changes size once landed: the frame holds still under the check.
    const widths = [...new Set(seen.slice(firstPlain).map((s) => s.width).filter((w) => w > 0))]
    check(widths.length === 1, `and the pill keeps its width as the check comes (${widths.join(", ")} px)`)
    check(seen.length > 0 && seen.every((s) => s.rings === 0), "with no ring at any point")
    check(!!(await until("the pick fills", async () => (await fillCount(run)) > fills, 5000)), "and the pick goes ahead")
  } catch (err) {
    check(false, `sign-in offer threw: ${(err as Error).message.split("\n")[0]}`)
    await diagnose(run, page, "sign-in offer")
  } finally {
    await close(run)
  }
}
/**
 * The pill is an element of the page: a page that restyles it (with
 * !important) to cover the form while a fill is on its way gets nothing
 * written; the pill counts as Deadbolt's own only where Deadbolt put it.
 */
async function coveredPill() {
  const run = await launch({ fillDelay: 1 })
  const page = await run.context.newPage()
  try {
    await page.goto(`${site}/login?next=home`)
    const menu = await menuOn(page)
    if (menu) {
      await menu.locator("button.row").first().click()
      await until("the menu folds into a pill", async () => (await menu.locator(".pill").count().catch(() => 0)) > 0)
      // The host's own styles are inline and !important, which no stylesheet
      // beats; a page script can still rewrite them, and does after every write.
      await page.evaluate(() => {
        const host = document.querySelector(":popover-open") as HTMLElement
        const stretch = "position:fixed !important;inset:0 !important;width:100vw !important;height:100vh !important;margin:0 !important;display:block !important"
        // Only when Deadbolt changed it back (its own write sets a pixel width), or this would answer itself.
        new MutationObserver(() => host.style.width !== "100vw" && (host.style.cssText = stretch)).observe(host, { attributes: true, attributeFilter: ["style"] })
        host.style.cssText = stretch
      })
      await until("the delayed fill reaches the host", async () => (await fillCount(run)) > 0)
      await Bun.sleep(2500)
      check((await page.inputValue("#email")) === "" && (await page.inputValue("#password")) === "", "a pill the page stretched over the form isn't Deadbolt's own: nothing is written under it")
    }
  } catch (err) {
    check(false, `covered pill threw: ${(err as Error).message.split("\n")[0]}`)
    await diagnose(run, page, "covered pill")
  } finally {
    await close(run)
  }
}

/** Navigating away while the host is still answering: the new page gets nothing. */
async function midFill() {
  const run = await launch({ fillDelay: 2 })
  const page = await run.context.newPage()
  try {
    await page.goto(`${site}/login?next=home`)
    const menu = await menuOn(page)
    if (menu) {
      await menu.locator("button.row").first().click()
      await until("the menu tucks into a chip whose ring turns while the fill waits", async () => (await menu.locator(".pill:not(.ok) .ring:not(.ok)").count().catch(() => 0)) > 0)
      await page.goto(`${site}/login?next=home`)
      await until("the delayed fill reaches the host", async () => (await fillCount(run)) > 0)
      await Bun.sleep(3000)
      check((await page.inputValue("#email")) === "" && (await page.inputValue("#password")) === "", "a fill that lands after navigating fills nothing")
    }
  } catch (err) {
    check(false, `navigation during fill threw: ${(err as Error).message.split("\n")[0]}`)
    await diagnose(run, page, "mid-fill")
  } finally {
    await close(run)
  }
}

/** Back to a page from the back/forward cache: no stale menu, and filling works again from a fresh report. */
async function backForward() {
  const run = await launch({ bfcache: true })
  const page = await run.context.newPage()
  // Chrome says whether a navigation came from the cache, and if not, why.
  const cdp = await run.context.newCDPSession(page)
  const navigations: string[] = []
  const notUsed: string[] = []
  cdp.on("Page.backForwardCacheNotUsed", (e: { notRestoredExplanations: Array<{ reason: string; type: string }> }) => {
    for (const r of e.notRestoredExplanations) notUsed.push(`${r.type}:${r.reason}`)
  })
  cdp.on("Page.frameNavigated", (e: { type: string; frame: { parentId?: string } }) => void (!e.frame.parentId && navigations.push(e.type)))
  await cdp.send("Page.enable")
  try {
    await page.goto(`${site}/login?next=home`)
    const start = Date.now()
    if (!(await menuOn(page, "#email", 30_000))) await diagnose(run, page, "bfcache first menu")
    else console.log(`  first menu after ${Date.now() - start}ms`)
    // A page holding an extension frame can't enter the cache (EmbedderExtensionFrame),
    // so leave with the menu closed, as after any fill.
    await page.keyboard.press("Escape")
    await until("esc closes the menu", () => !extensionFrame(page, "menu.html"))
    // Another site: same-site navigations may keep the browsing instance, which keeps the page out of the cache.
    await page.goto(`http://127.0.0.1:${server.port}/home`)
    // A page restored from the cache fires no load event.
    await page.goBack({ waitUntil: "commit" })
    await until("back on the login page", () => navigations.length === 3 || notUsed.length > 0)
    await Bun.sleep(500)
    const restored = navigations.at(-1) === "BackForwardCacheRestore"
    if (check(restored, `the login page comes back from the back/forward cache${notUsed.length ? ` (not: ${notUsed.join(", ")})` : ""}`)) {
      check(!extensionFrame(page, "menu.html"), "with no menu left open")
      const p = await popup(run, site)
      await p.locator("button", { hasText: "Fill" }).first().click()
      check(!!(await until("popup fill after restore", async () => (await page.inputValue("#password")) === "correct horse")), "the popup fills the restored page")
      await p.close()
      await page.evaluate(() => {
        for (const el of document.querySelectorAll("input")) el.value = ""
      })
      // Picked with the keyboard: headless Chromium on Linux sends a click on
      // a frame added to a restored page to the page itself (the host element
      // gets it, the menu never does) until the page is reloaded, a hit-test
      // gap in the browser no script can fill. Keyboard input goes to the
      // focused frame instead, so this still runs the whole pick.
      if (await menuOn(page)) {
        await page.focus("#email")
        await page.keyboard.press("ArrowDown")
        await Bun.sleep(300)
        await page.keyboard.press("ArrowDown")
        await Bun.sleep(300)
        await page.keyboard.press("Enter")
        check(!!(await until("menu fill after restore", async () => (await page.inputValue("#password")) === "hunter2")), "and so does a new menu")
      }
    }
  } catch (err) {
    check(false, `bfcache threw: ${(err as Error).message.split("\n")[0]}`)
    await diagnose(run, page, "bfcache")
  } finally {
    await close(run)
  }
}

// ---- Passkeys (a real daemon signs) ------------------------------------------------

/** The daemon's AAGUID (crates/cli/src/webauthn.rs): a credential with it is Deadbolt's. */
const DEADBOLT_AAGUID = "3a31ecda-fefc-f251-1f3e-a11bfdc1de5f"

type Outcome = { ok: boolean; value: any }
const startCall = (target: Page | Frame, name: string, kind: "create" | "get", json: unknown, extra: Record<string, unknown> = {}) =>
  target.evaluate(([n, k, j, e]) => (window as any).start(n, k, j, e), [name, kind, json, extra] as const)
const outcome = (target: Page | Frame, name: string, what: string, timeout = 15_000) =>
  until<Outcome>(what, () => target.evaluate((n) => (window as any).result(n), name), timeout)
/** The client data in a credential's JSON. */
const clientData = (credential: any) => JSON.parse(Buffer.from(credential.response.clientDataJSON, "base64url").toString())
/** Deadbolt's credentials are for the page's own origin, never cross-origin. */
const ownOrigin = (credential: any, how: string) => {
  const data = clientData(credential)
  check(data.origin === site && data.crossOrigin === false && !("topOrigin" in data), `${how}: crossOrigin is false (${JSON.stringify({ crossOrigin: data.crossOrigin, topOrigin: data.topOrigin })})`)
}
/** A frame of `page` showing the passkey test page, once its script runs. */
const passkeyFrame = (page: Page, what: string, match: (f: Frame) => boolean) =>
  until(what, async () => {
    const f = page.frames().find((f) => f !== page.mainFrame() && f.url().endsWith("/passkey") && match(f))
    return f && (await f.evaluate(() => typeof (window as any).start === "function").catch(() => false)) ? f : null
  })

/**
 * Every navigator.credentials.get that reaches the browser's own WebAuthn,
 * by mediation, in `__nativeGets`. An init script runs before the
 * extension's document_start scripts, so Deadbolt's hook (passkey-hook.ts)
 * wraps this spy and hands it only what it falls back on; `__spyUnder`
 * says the hook wasn't there first.
 */
const NATIVE_GETS = () => {
  const proto = CredentialsContainer.prototype as any
  const w = window as any
  w.__nativeGets = []
  w.__spyUnder = !proto[Symbol.for("deadbolt.passkeys")]
  const get = proto.get
  proto.get = function (this: CredentialsContainer, options?: any) {
    w.__nativeGets.push(options?.mediation ?? "optional")
    return get.call(this, options)
  }
}

/**
 * What the page's passkey autofill does, as Apple's sign-in frame: marks
 * the account field `webauthn` and starts a conditional get, whose state
 * stays in `__conditional`.
 */
const CONDITIONAL_GET = (selector: string) => {
  const w = window as any
  document.querySelector(selector)!.setAttribute("autocomplete", "username webauthn")
  w.__conditional = "pending"
  navigator.credentials.get({ mediation: "conditional", publicKey: { challenge: crypto.getRandomValues(new Uint8Array(32)) } } as CredentialRequestOptions).then(
    () => (w.__conditional = "answered"),
    (e) => (w.__conditional = e.name),
  )
}
const nativeGets = (target: Page | Frame) => target.evaluate(() => ({ under: (window as any).__spyUnder as boolean, gets: (window as any).__nativeGets as string[], secure: window.isSecureContext }))
const conditionalState = (target: Page | Frame) => target.evaluate(() => (window as any).__conditional as string)

/**
 * A passkey autofill sign-in (mediation "conditional") where Deadbolt's
 * inline menu opens: the top page, and Apple's sign-in frame in App Store
 * Connect (idmsa inside appstoreconnect, one site). The browser draws its
 * own passkey dropdown in browser UI, over Deadbolt's menu, so Deadbolt
 * holds the call: its menu shows, the browser's get is never called, and
 * picking a login fills it and leaves the call waiting. A cross-site
 * frame's call still goes to the browser.
 */
async function conditionalHeld() {
  const port = server.port
  const apple = `http://appstoreconnect.apple.test:${port}`
  const run = await launch({ secure: [apple, `http://idmsa.apple.test:${port}`, `http://idmsa.evilpay.test:${port}`] })
  await run.context.addInitScript(NATIVE_GETS)
  const page = await run.context.newPage()
  const menuNow = async () => {
    const f = extensionFrame(page, "menu.html")
    return f && (await f.locator("button.row").count()) > 0 ? f : null
  }
  try {
    // The top page.
    await page.goto(`${site}/passkey`)
    await formFound(page)
    await page.evaluate(CONDITIONAL_GET, "#email")
    const top = await menuOn(page, "#email")
    const spied = await nativeGets(page)
    check(spied.under && spied.secure, `the spy sits under Deadbolt's hook, in a secure context (${JSON.stringify(spied)})`)
    check(!!top, "a top page's conditional get leaves Deadbolt's menu to open on its webauthn field")
    check(spied.gets.length === 0, `and the browser's get is never called (${spied.gets})`)
    if (top) {
      await top.locator("button.row", { hasText: "alex@acme.test" }).click()
      check(!!(await until("the top page's field fills", async () => (await page.inputValue("#email")) === "alex@acme.test")), "picking a login fills it")
      await Bun.sleep(300)
      check((await conditionalState(page)) === "pending", `and leaves the conditional get waiting (${await conditionalState(page)})`)
    }

    // Apple's sign-in frame.
    await page.goto(`${apple}/apple/login`)
    const widget = await until("the sign-in frame loads", () => page.frames().find((f) => f.url().includes("/appleauth/auth/signin")) ?? null)
    if (widget) {
      const reports = async () => (await run.worker.evaluate(() => (globalThis as unknown as { __seen: string[] }).__seen)).filter((s) => /^db:page@[1-9]\d*:\/appleauth\/auth\/signin$/.test(s)).length
      await until("the frame's form is found", async () => (await reports()) > 0, 15_000)
      const before = await reports()
      await widget.evaluate(CONDITIONAL_GET, "#account_name_text_field")
      // If the new autocomplete changes the frame's form (its field's role), let it report again before the click.
      for (let i = 0; i < 30 && (await reports()) <= before; i++) await Bun.sleep(100)
      await widget.click("#account_name_text_field")
      const menu = await until("the menu opens for the frame's field", menuNow, 15_000)
      const framed = await nativeGets(widget)
      check(framed.under && framed.secure, `the frame's spy sits under the hook, in a secure context (${JSON.stringify(framed)})`)
      check(!!menu && menu.parentFrame() === page.mainFrame(), "Apple's frame's conditional get leaves Deadbolt's menu to open in the top page")
      check(framed.gets.length === 0, `and the browser's get is never called (${framed.gets})`)
      check(((await menu?.locator(".row .sub").allTextContents()) ?? []).every((s) => !s.startsWith("Passkey")), "with logins only: the daemon's client data couldn't say cross-origin")
      if (menu) {
        await settled(menu)
        await menu.locator("button.row", { hasText: "alex@acme.test" }).click()
        check(!!(await until("the frame's field fills", async () => (await widget.inputValue("#account_name_text_field")) === "alex@acme.test")), "picking a login fills the frame")
        check((await conditionalState(widget)) === "pending", `and leaves its conditional get waiting (${await conditionalState(widget)})`)
      } else await diagnose(run, page, "conditionalHeld")
    }

    // A cross-site frame: the browser's own.
    await page.goto(`${apple}/apple/login?frame=idmsa.evilpay.test`)
    const evil = await until("the cross-site frame loads", () => page.frames().find((f) => f.url().startsWith(`http://idmsa.evilpay.test:${port}/`)) ?? null)
    if (evil) {
      await until("its field shows", () => evil.evaluate(() => !!document.querySelector("#account_name_text_field")).catch(() => false))
      await evil.evaluate(CONDITIONAL_GET, "#account_name_text_field")
      const went = await until("the cross-site frame's get reaches the browser", async () => ((await nativeGets(evil)).gets.includes("conditional") ? true : null), 5000)
      check(!!went, "a cross-site frame's conditional get goes to the browser")
    }
  } catch (err) {
    check(false, `conditionalHeld threw: ${(err as Error).message.split("\n")[0]}`)
    await diagnose(run, page, "conditionalHeld")
  } finally {
    await close(run)
  }
}

/** A throwaway Deadbolt store and the environment that points the binary at it. */
async function deadboltStore() {
  // Short: the daemon's socket path must fit in a sockaddr (104 bytes on macOS).
  const dir = await mkdtemp(process.platform === "darwin" ? "/tmp/dbpk-" : join(tmpdir(), "dbpk-"))
  const env = {
    DEADBOLT_HOME: join(dir, "home"),
    XDG_RUNTIME_DIR: join(dir, "run"),
    XDG_STATE_HOME: join(dir, "state"),
    XDG_CONFIG_HOME: join(dir, "config"),
    DEADBOLT_NET: "local",
    DEADBOLT_KDF: "fast",
    DEADBOLT_PASSPHRASE: "correct horse battery",
  }
  const cli = (...args: string[]) => {
    const r = Bun.spawnSync([deadbolt!, ...args], { env: { ...process.env, ...env }, stdin: "ignore" })
    return { ok: r.exitCode === 0, out: `${r.stdout}${r.stderr}` }
  }
  /** `deadbolt debug approve`: answers the next approval card as Deadbolt's app would; resolves to the card once it's answered. */
  const approve = async (deny = false) => {
    const child = Bun.spawn([deadbolt!, "debug", "approve", ...(deny ? ["--deny"] : [])], { env: { ...process.env, ...env }, stdin: "ignore", stdout: "pipe", stderr: "inherit" })
    const lines = child.stdout.pipeThrough(new TextDecoderStream()).getReader()
    let buffered = ""
    const line = async () => {
      while (!buffered.includes("\n")) {
        const { value, done } = await lines.read()
        if (done) throw new Error("debug approve ended early")
        buffered += value
      }
      const at = buffered.indexOf("\n")
      const one = buffered.slice(0, at)
      buffered = buffered.slice(at + 1)
      return JSON.parse(one) as Record<string, unknown>
    }
    const watching = await line()
    if (watching.watching !== true) throw new Error(`debug approve said ${JSON.stringify(watching)}`)
    const card = line().then(async (c) => (await child.exited, c))
    return { card, kill: () => child.kill() }
  }
  return { dir, env, cli, approve }
}

/**
 * Connects this run's browser profile (docs/autofill.md, "Enrolled
 * profiles"): until then the real host serves it nothing. The popup's
 * "Connect this browser", approved on the card `deadbolt debug approve`
 * answers as Deadbolt's app.
 */
async function connectBrowser(run: Run, store: Awaited<ReturnType<typeof deadboltStore>>, tabPrefix: string) {
  const approver = await store.approve()
  try {
    const p = await popup(run, tabPrefix, "connect-browser")
    const button = p.locator("button", { hasText: "Connect this browser" })
    if (!check(await button.count() > 0, "a new browser profile is offered \"Connect this browser\", not logins")) return false
    await button.first().click()
    const card = await Promise.race([approver.card, Bun.sleep(30_000).then(() => null)])
    if (!check(!!card && JSON.stringify(card).includes("profile"), "the approval card names a browser profile")) return false
    const ready = await until("the popup shows the vault once the profile is connected", async () => (await p.locator("button", { hasText: "Connect this browser" }).count()) === 0 || null)
    await p.close().catch(() => {})
    return !!ready
  } finally {
    approver.kill()
  }
}

async function passkeys() {
  if (!deadbolt) return void console.log("skip: passkeys need --deadbolt <path to the deadbolt binary>")
  const store = await deadboltStore()
  const init = store.cli("init", "--device-name", "e2e")
  if (!check(init.ok, "a throwaway store is set up")) return void console.log(init.out)
  const run = await launch({ realHost: store.env })
  const page = await run.context.newPage()
  const rpID = "localhost"
  // The browser's own WebAuthn, for the calls Deadbolt hands back to it.
  const cdp = await run.context.newCDPSession(page)
  await cdp.send("WebAuthn.enable", { enableUI: false })
  await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: { protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true },
  })
  const prompt = async (name: string) => {
    if (!(await offered(run, `${name}: the passkey prompt badges the toolbar button`))) return null
    return popup(run, site, name)
  }
  const press = async (p: Page, label: string) => {
    await p.locator(".passkey-prompt button", { hasText: label }).first().click()
    await p.close().catch(() => {})
  }
  try {
    // Connected before any passkey page loads, as a profile that was
    // connected all along: a page loaded while it wasn't parks its autofill
    // sign-in, which connecting then retries (see bg/passkeys.ts later).
    await page.goto(site)
    if (!(await connectBrowser(run, store, site))) return
    await page.goto(`${site}/passkey`)
    await formFound(page)

    // Registration, asked in the guarded in-page surface and signed by the daemon.
    const reg = await generateRegistrationOptions({
      rpName: "Acme",
      rpID,
      userName: "alex@acme.test",
      attestationType: "none",
      authenticatorSelection: { residentKey: "required", userVerification: "preferred" },
      supportedAlgorithmIDs: [-7, -257],
    })
    await startCall(page, "register", "create", reg)
    const save = await until("the modal passkey prompt opens", async () => {
      const frame = extensionFrame(page, "menu.html")
      return frame && await frame.locator(".passkey-prompt").count() ? frame : null
    })
    if (save) await settled(save)
    let credential: WebAuthnCredential | null = null
    if (save) {
      check((await save.locator(".passkey-prompt h2").textContent()) === "Save a passkey for localhost?", "the in-page prompt asks to save a passkey for the site")
      await shot(page, "passkey-modal")
      await save.locator(".passkey-prompt button", { hasText: "Save" }).last().click()
      const made = await outcome(page, "register", "registration settles")
      if (check(!!made?.ok, `the page gets a credential (${made?.value && !made.ok ? made.value : "ok"})`)) {
        const v = await verifyRegistrationResponse({ response: made!.value, expectedChallenge: reg.challenge, expectedOrigin: site, expectedRPID: rpID, requireUserVerification: false }).catch((e) => {
          check(false, `registration verifies: ${e.message}`)
          return null
        })
        if (v && check(v.verified, "@simplewebauthn/server verifies the registration")) {
          const info = v.registrationInfo!
          check(info.aaguid === DEADBOLT_AAGUID, `the daemon made it (AAGUID ${info.aaguid})`)
          check(info.fmt === "none" && info.credentialType === "public-key", "with none attestation")
          check(info.credentialDeviceType === "multiDevice" && info.credentialBackedUp, "flagged as a synced (backed-up) passkey")
          check(!info.userVerified, "and not user-verified: no Touch ID here")
          check(info.credential.counter === 0, "with a zero sign counter")
          ownOrigin(made!.value, "registration")
          credential = info.credential
        }
      }
      const shown = store.cli("show", "--reveal", rpID)
      check(shown.ok && shown.out.includes("alex@acme.test") && !shown.out.includes("private-key"), "the vault has the passkey, and never shows its private key")
    }

    // The same account again: the site excluded it, so it's already saved.
    if (credential) {
      await startCall(page, "again", "create", { ...reg, excludeCredentials: [{ id: credential.id, type: "public-key" }] })
      const again = await prompt("passkey-registered")
      if (again) {
        check((await again.locator(".passkey-prompt h2").textContent()) === "This passkey is already saved", "an excluded passkey shows as already saved")
        await press(again, "OK")
        const r = await outcome(page, "again", "excluded registration settles")
        check(!!r && !r.ok && String(r.value).startsWith("InvalidStateError"), `and the page gets InvalidStateError (${r?.value})`)
      }
    }

    // Modal sign-in: the popup lists the site's passkeys.
    if (credential) {
      const auth = await generateAuthenticationOptions({ rpID, userVerification: "preferred" })
      await startCall(page, "modal", "get", auth)
      const signIn = await prompt("passkey-sign-in")
      if (signIn) {
        check((await signIn.locator(".passkey-prompt .account-title").allTextContents()).join(",") === "alex@acme.test", "the popup lists the passkey by username")
        await press(signIn, "Sign in")
        const r = await outcome(page, "modal", "modal sign-in settles")
        if (check(!!r?.ok, `modal sign-in returns an assertion (${r && !r.ok ? r.value : "ok"})`)) {
          await verifyAssertion(r!.value, auth.challenge, credential, "modal")
          ownOrigin(r!.value, "modal sign-in")
        }
      }
    }

    // Autofill sign-in: the passkey waits in the inline menu.
    if (credential) {
      await page.reload()
      await formFound(page)
      const auth = await generateAuthenticationOptions({ rpID, userVerification: "preferred" })
      await startCall(page, "auto", "get", auth, { mediation: "conditional" })
      await Bun.sleep(500)
      check((await badge(run)) === "", "an autofill sign-in opens no prompt by itself")
      const menu = await menuOn(page, "#email")
      if (menu) {
        check((await menu.locator(".row .title").allTextContents()).join(",") === "alex@acme.test", "the inline menu offers the passkey")
        const sub = (await menu.locator(".row .sub").first().textContent()) ?? ""
        check(/^Passkey · \S/.test(sub), `as a passkey, with its vault (${sub})`)
        await shot(page, "passkey-menu", { x: 250, y: 80, width: 420, height: 240 })
        await menu.locator("button.row").first().click()
        const r = await outcome(page, "auto", "autofill sign-in settles")
        if (check(!!r?.ok, `picking it signs in (${r && !r.ok ? r.value : "ok"})`)) {
          await verifyAssertion(r!.value, auth.challenge, credential, "autofill")
          ownOrigin(r!.value, "autofill sign-in")
          check(!!(await until("the passkey chip gets its check", async () => (await menu.locator(".pill.ok .pill-badge").count().catch(() => 0)) === 1)), "the completed passkey pick checks its tile")
        }
      } else await diagnose(run, page, "passkey menu")
    }

    // The page's AbortSignal ends the prompt.
    await startCall(page, "aborted", "get", await generateAuthenticationOptions({ rpID }))
    if (await offered(run, "a modal sign-in badges the toolbar button")) {
      await page.evaluate(() => (window as any).abort("aborted"))
      const r = await outcome(page, "aborted", "aborted sign-in settles")
      check(!!r && !r.ok && String(r.value).startsWith("AbortError"), `an aborted sign-in rejects with AbortError (${r?.value})`)
      check(!!(await until("abort clears the badge", async () => (await badge(run)) === "")), "and the prompt goes away")
    }

    // Leaving the page ends its prompt.
    await startCall(page, "left", "get", await generateAuthenticationOptions({ rpID }))
    if (await offered(run, "another sign-in badges the toolbar button")) {
      await page.goto(`${site}/home`)
      check(!!(await until("navigation clears the badge", async () => (await badge(run)) === "")), "navigating away ends the passkey prompt")
      const p = await popup(run, site)
      check((await p.locator(".passkey-prompt").count()) === 0, "and the popup no longer shows it")
      await p.close()
    }

    // A page flooding calls takes its own tab's few slots; another tab's
    // abort still lands at once, and its next sign-in still works.
    if (credential) {
      await page.goto(`${site}/passkey?b`)
      await formFound(page)
      const b = `${site}/passkey?b`
      await startCall(page, "waiting", "get", await generateAuthenticationOptions({ rpID }))
      if (await until("the other tab's sign-in badges its button", async () => (await badge(run, b)) === "1", 20_000)) {
        const flood = await run.context.newPage()
        await flood.goto(`${site}/passkey?flood`)
        await flood.bringToFront()
        const auth = await generateAuthenticationOptions({ rpID })
        const reg = await generateRegistrationOptions({ rpName: "Acme", rpID, userName: "flood@acme.test", attestationType: "none", supportedAlgorithmIDs: [-7] })
        await flood.evaluate(
          ([a, r]) => {
            for (let i = 0; i < 40; i++) (window as any).start(`flood${i}`, i % 2 ? "create" : "get", i % 2 ? r : a)
          },
          [auth, reg] as const,
        )
        const refused = await until("the flood past the tab's slots is refused", async () => {
          const done = (await flood.evaluate(() => (window as any).results("flood"))) as (Outcome | null)[]
          return done.filter((r) => r && !r.ok && String(r.value).startsWith("NotAllowedError")).length >= 32 && done
        })
        check(!!refused, `a flooding page gets NotAllowedError past its tab's slots (${refused ? refused.filter(Boolean).length : 0} of 40 settled)`)
        const started = Date.now()
        await page.evaluate(() => (window as any).abort("waiting"))
        const r = await outcome(page, "waiting", "the other tab's abort settles", 3000)
        check(!!r && !r.ok && String(r.value).startsWith("AbortError") && Date.now() - started < 3000, `another tab's abort lands during the flood (${r?.value}, ${Date.now() - started}ms)`)
        await flood.close()
        await page.bringToFront()
        const auth2 = await generateAuthenticationOptions({ rpID, userVerification: "preferred" })
        await startCall(page, "after-flood", "get", auth2)
        if (await until("a sign-in after the flood badges its button", async () => (await badge(run, b)) === "1", 20_000)) {
          await press(await popup(run, b), "Sign in")
          const after = await outcome(page, "after-flood", "the sign-in after the flood settles")
          if (check(!!after?.ok, `and its next sign-in works (${after && !after.ok ? after.value : "ok"})`)) await verifyAssertion(after!.value, auth2.challenge, credential, "after the flood")
        }
      }
    }

    // Use another device: the browser's own WebAuthn takes over.
    let nativeId: string | null = null
    await page.goto(`${site}/passkey`)
    await formFound(page)
    const other = await generateRegistrationOptions({ rpName: "Acme", rpID, userName: "other@acme.test", attestationType: "none", supportedAlgorithmIDs: [-7] })
    await startCall(page, "native", "create", other)
    const choose = await prompt("passkey-other-device")
    if (choose) {
      // The real popup is a bubble over the site's tab, which stays shown;
      // here it is a tab of its own, and Chromium refuses the browser's
      // WebAuthn ("the page does not have focus") unless the site's tab is
      // the one shown. Show it, as the real popup leaves it.
      await page.bringToFront()
      await press(choose, "Use another device")
      const r = await outcome(page, "native", "fallback registration settles")
      const v = r?.ok ? await verifyRegistrationResponse({ response: r.value, expectedChallenge: other.challenge, expectedOrigin: site, expectedRPID: rpID }).catch(() => null) : null
      check(!!v?.verified && v.registrationInfo!.aaguid !== DEADBOLT_AAGUID, `"Use another device" hands the call to the browser (${r?.ok ? v?.registrationInfo?.aaguid : r?.value})`)
      if (v?.verified) nativeId = v.registrationInfo!.credential.id
    }

    // Credential lists Deadbolt can't take whole go to the browser whole,
    // even with Deadbolt's own passkey on them: one past 64 entries (which
    // the browser refuses too), or one with an entry that isn't a public-key id.
    if (credential && nativeId) {
      const filler = () => Buffer.from(crypto.getRandomValues(new Uint8Array(16))).toString("base64url")
      const lists = {
        long: [credential.id, ...Array.from({ length: 63 }, filler), nativeId].map((id) => ({ id, type: "public-key" })),
        odd: [{ id: credential.id, type: "public-key" }, { id: filler(), type: "future-type" }, { id: nativeId, type: "public-key" }],
      }
      for (const [name, allowCredentials] of Object.entries(lists)) {
        await startCall(page, `list-${name}`, "get", { ...(await generateAuthenticationOptions({ rpID })), allowCredentials })
        const r = await outcome(page, `list-${name}`, `the ${name} allow list settles`)
        if (name === "long") check(!!r && !r.ok && /^RangeError: .*allowCredentials.*\(64\)/.test(r.value), `a 65-entry allow list goes whole to the browser, which refuses it (${r?.ok ? r.value.id : r?.value})`)
        else check(!!r?.ok && r.value.id === nativeId, `a mixed-type allow list goes whole to the browser (${r?.ok ? (r.value.id === nativeId ? "the browser's passkey" : r.value.id) : r?.value})`)
        check((await badge(run)) === "", "with no Deadbolt prompt")
      }
    }

    // A same-origin frame is Deadbolt's.
    if (credential) {
      await page.goto(`${site}/passkey/same`)
      const frame = await passkeyFrame(page, "the same-origin frame loads", () => true)
      if (frame) {
        const auth = await generateAuthenticationOptions({ rpID })
        await startCall(frame, "same", "get", auth)
        const signIn = await prompt("passkey-same-frame")
        if (signIn) {
          await press(signIn, "Sign in")
          const r = await outcome(frame, "same", "same-origin frame sign-in settles")
          if (check(!!r?.ok, `a same-origin frame signs in with Deadbolt (${r && !r.ok ? r.value : "ok"})`)) ownOrigin(r!.value, "same-origin frame")
        }
      }
    }

    // The site inside another origin inside the site: the browser's, which
    // marks it cross-origin.
    if (nativeId) {
      await page.goto(`${site}/passkey/nested`)
      const inner = await passkeyFrame(page, "the nested frame loads", (f) => !!f.parentFrame()?.url().startsWith("http://127.0.0.1"))
      if (inner) {
        await startCall(inner, "nested", "get", await generateAuthenticationOptions({ rpID }))
        const r = await outcome(inner, "nested", "nested-frame sign-in settles")
        const data = r?.ok ? clientData(r.value) : null
        check(!!data && data.crossOrigin === true && r!.value.id === nativeId, `a frame under another origin gets the browser's flow (${data ? `crossOrigin ${data.crossOrigin}` : r?.value})`)
        check((await badge(run, `${site}/passkey/nested`)) === "", "with no Deadbolt prompt")
      }
    }

    // Where Permissions Policy turns WebAuthn off, the browser refuses it.
    await page.goto(`${site}/passkey/denied`)
    for (const kind of ["get", "create"] as const) {
      await startCall(page, `denied-${kind}`, kind, kind === "get" ? await generateAuthenticationOptions({ rpID }) : reg)
      const r = await outcome(page, `denied-${kind}`, `policy-denied ${kind} settles`)
      check(!!r && !r.ok && String(r.value).startsWith("NotAllowedError") && !String(r.value).includes("Deadbolt"), `a page whose policy denies ${kind} gets the browser's refusal (${r?.value})`)
    }
    check((await badge(run, `${site}/passkey/denied`)) === "", "with no Deadbolt prompt")
    await page.goto(`${site}/passkey/same-denied`)
    const denied = await passkeyFrame(page, "the denied frame loads", () => true)
    if (denied) {
      await startCall(denied, "frame-denied", "get", await generateAuthenticationOptions({ rpID }))
      const r = await outcome(denied, "frame-denied", "policy-denied frame settles")
      check(!!r && !r.ok && String(r.value).startsWith("NotAllowedError") && !String(r.value).includes("Deadbolt"), `so does a frame its page denies (${r?.value})`)
      check((await badge(run, `${site}/passkey/same-denied`)) === "", "with no Deadbolt prompt")
    }
    await page.goto(`${site}/passkey`)
    await formFound(page)

    // Lists the page passes as generators reach the browser whole, after
    // Deadbolt has read them: a restricted sign-in never turns into discovery,
    // an exclusion never vanishes, and RS256-only stays RS256-only.
    if (credential && nativeId) {
      const filler = () => Buffer.from(crypto.getRandomValues(new Uint8Array(16))).toString("base64url")
      const allowCredentials = [credential.id, ...Array.from({ length: 63 }, filler), nativeId].map((id) => ({ id, type: "public-key" }))
      await startCall(page, "gen-allow", "get", { ...(await generateAuthenticationOptions({ rpID })), allowCredentials }, { generator: true })
      const allowed = await outcome(page, "gen-allow", "the generated allow list settles")
      check(!!allowed && !allowed.ok && /^RangeError: .*allowCredentials.*\(64\)/.test(allowed.value), `a generated 65-entry allow list reaches the browser whole (${allowed?.ok ? `signed with ${allowed.value.id === nativeId ? "the browser's passkey" : allowed.value.id}` : allowed?.value})`)
      const excluded = await generateRegistrationOptions({ rpName: "Acme", rpID, userName: "gen@acme.test", attestationType: "none", supportedAlgorithmIDs: [-7] })
      const excludeCredentials = [{ id: nativeId, type: "public-key" }, { id: filler(), type: "future-type" }]
      await startCall(page, "gen-exclude", "create", { ...excluded, excludeCredentials }, { generator: true })
      const ex = await outcome(page, "gen-exclude", "the generated exclude list settles")
      check(!!ex && !ex.ok && String(ex.value).startsWith("InvalidStateError"), `a generated exclude list still excludes in the browser (${ex?.ok ? "made a passkey" : ex?.value})`)
      const rs = await generateRegistrationOptions({ rpName: "Acme", rpID, userName: "gen-rsa@acme.test", attestationType: "none", supportedAlgorithmIDs: [-257] })
      await startCall(page, "gen-rsa", "create", rs, { generator: true })
      const made = await outcome(page, "gen-rsa", "the generated RS256-only registration settles")
      check(!!made?.ok && made.value.response.publicKeyAlgorithm === -257, `generated RS256-only params go to the browser (${made?.ok ? made.value.response.publicKeyAlgorithm : made?.value})`)
      check((await badge(run)) === "", "none of them asks Deadbolt's user")
    }

    // A site that doesn't take ES256 gets the browser's flow without asking.
    const rsa = await generateRegistrationOptions({ rpName: "Acme", rpID, userName: "rsa@acme.test", attestationType: "none", supportedAlgorithmIDs: [-257] })
    await startCall(page, "rsa", "create", rsa)
    const rsaDone = await outcome(page, "rsa", "RS256-only registration settles")
    check((await badge(run)) === "", "an RS256-only site gets no Deadbolt prompt")
    check(!!rsaDone && (rsaDone.ok ? rsaDone.value.response.publicKeyAlgorithm !== -7 : !String(rsaDone.value).includes("Deadbolt")), `and goes to the browser (${rsaDone?.ok ? "made by the browser" : rsaDone?.value})`)

    // Another site's rpId: refused before anyone is asked.
    await startCall(page, "wrong", "create", { ...(await generateRegistrationOptions({ rpName: "Evil", rpID: "example.com", userName: "alex" })) })
    const wrong = await outcome(page, "wrong", "wrong-rpId registration settles")
    check(!!wrong && !wrong.ok && wrong.value === "SecurityError: This relying party ID isn't this site's.", `a wrong rpId is Deadbolt's SecurityError (${wrong?.value})`)
    await startCall(page, "wrong-get", "get", await generateAuthenticationOptions({ rpID: "com" }))
    const wrongGet = await outcome(page, "wrong-get", "public-suffix sign-in settles")
    check(!!wrongGet && !wrongGet.ok && wrongGet.value === "SecurityError: This relying party ID isn't this site's.", `a public suffix rpId is too (${wrongGet?.value})`)
    check((await badge(run)) === "", "and neither asks the user")

    // Sandboxed frames and pages: opaque origins get nothing.
    await page.goto(`${site}/passkey/framed`)
    const frame = await passkeyFrame(page, "the sandboxed frame loads", () => true)
    if (frame) {
      await startCall(frame, "sandboxed", "get", await generateAuthenticationOptions({ rpID }))
      const r = await outcome(frame, "sandboxed", "sandboxed-frame sign-in settles")
      check(!!r && !r.ok && r.value === "NotAllowedError: Deadbolt offers no passkeys to sandboxed frames.", `a sandboxed frame is refused by Deadbolt (${r?.value})`)
    }
    await page.goto(`${site}/passkey/sandboxed`)
    await startCall(page, "csp", "create", reg)
    const csp = await outcome(page, "csp", "sandboxed-page registration settles")
    check(!!csp && !csp.ok && csp.value === "NotAllowedError: Deadbolt offers no passkeys to sandboxed frames.", `so is a page sandboxed by its CSP (${csp?.value})`)
    check((await badge(run, `${site}/passkey/sandboxed`)) === "", "with no prompt")
    // Passphrase user verification: a site that requires it, where Touch ID
    // can't verify the user (CI's Linux, and any Mac without an enrollment),
    // gets the vault's passphrase in the popup, and a real UV bit from the
    // daemon. A wrong passphrase is retryable: the page's own call never fails
    // for a typo.
    await page.goto(`${site}/passkey`)
    await formFound(page)
    const uv = await generateRegistrationOptions({
      rpName: "Acme",
      rpID,
      userName: "uv@acme.test",
      attestationType: "none",
      authenticatorSelection: { residentKey: "required", userVerification: "required" },
      supportedAlgorithmIDs: [-7],
    })
    /** Waits for the prompt to say the passphrase it was given is wrong. */
    const refused = (p: Page) =>
      until("the wrong passphrase is refused in the prompt", async () => {
        const text = await p.locator(".passkey-prompt .error").textContent().catch(() => "")
        return text?.includes("wrong") ? text : null
      })
    await startCall(page, "uv-create", "create", uv)
    const askSave = await prompt("passphrase-create")
    let uvCredential: WebAuthnCredential | null = null
    if (askSave) {
      check((await askSave.locator(".passkey-prompt h2").textContent()) === "Save a passkey for localhost?", "a required-verification sign-up asks to save a passkey in the popup")
      const box = askSave.locator("input#passkey-passphrase")
      check((await box.count()) === 1, "with the vault's passphrase, as no Touch ID can verify here")
      await box.fill("not the passphrase")
      await askSave.locator(".passkey-prompt button", { hasText: "Save" }).click()
      const said = await refused(askSave)
      check(said === "That passphrase is wrong. Try again.", `a wrong passphrase says so (${said})`)
      check((await box.inputValue()) === "", "and empties the box for another try")
      check((await page.evaluate(() => (window as any).result("uv-create"))) === null, "the page's call is still waiting: a typo never fails the ceremony")
      check((await badge(run)) === "1", "and the prompt stays on the toolbar button")
      // Enter submits the prompt's default action.
      await box.fill(store.env.DEADBOLT_PASSPHRASE)
      await box.press("Enter")
      const made = await outcome(page, "uv-create", "the required-verification registration settles")
      if (check(!!made?.ok, `the right passphrase completes the registration (${made && !made.ok ? made.value : "ok"})`)) {
        const v = await verifyRegistrationResponse({ response: made!.value, expectedChallenge: uv.challenge, expectedOrigin: site, expectedRPID: rpID, requireUserVerification: true }).catch((e) => {
          check(false, `the required-verification registration verifies: ${e.message}`)
          return null
        })
        if (check(!!v?.verified, "@simplewebauthn/server verifies it, UV required")) {
          check(v!.registrationInfo!.userVerified, "with the user verified: the vault's passphrase was the verification")
          uvCredential = v!.registrationInfo!.credential
        }
      }
      await askSave.close().catch(() => {})
    } else await diagnose(run, page, "passphrase registration")

    if (uvCredential) {
      const auth = await generateAuthenticationOptions({ rpID, userVerification: "required", allowCredentials: [{ id: uvCredential.id }] })
      await startCall(page, "uv-get", "get", auth)
      const askSignIn = await prompt("passphrase-sign-in")
      if (askSignIn) {
        check((await askSignIn.locator(".passkey-prompt h2").textContent()) === "Sign in to localhost with a passkey?", "a required-verification sign-in asks in the popup")
        const box = askSignIn.locator("input#passkey-passphrase")
        check((await box.count()) === 1, "for the vault's passphrase")
        await box.fill("not the passphrase")
        await askSignIn.locator(".passkey-prompt button", { hasText: "Sign in" }).first().click()
        check((await refused(askSignIn)) !== null, "a wrong one is refused there too")
        check((await page.evaluate(() => (window as any).result("uv-get"))) === null, "while the page's call waits")
        await box.fill(store.env.DEADBOLT_PASSPHRASE)
        await askSignIn.locator(".passkey-prompt button", { hasText: "Sign in" }).first().click()
        const r = await outcome(page, "uv-get", "the required-verification sign-in settles")
        if (check(!!r?.ok, `the right passphrase signs in (${r && !r.ok ? r.value : "ok"})`)) {
          const v = await verifyAuthenticationResponse({ response: r!.value, expectedChallenge: auth.challenge, expectedOrigin: site, expectedRPID: rpID, credential: uvCredential, requireUserVerification: true }).catch((e) => {
            check(false, `the required-verification assertion verifies: ${e.message}`)
            return null
          })
          if (v) check(v.verified && v.authenticationInfo.userVerified, "@simplewebauthn/server verifies the assertion, UV required")
          ownOrigin(r!.value, "required-verification sign-in")
        }
        await askSignIn.close().catch(() => {})
      } else await diagnose(run, page, "passphrase sign-in")
    }

    // Two passkeys are Deadbolt's now (the first, and the passphrase-verified one);
    // the browser's own fallbacks never land in the vault.
    const after = store.cli("ls")
    const saved = ["alex@acme.test", "uv@acme.test"].every((name) => after.out.includes(name))
    check(after.ok && saved && !after.out.includes("other@acme.test") && !after.out.includes("rsa@acme.test"), `only the passkeys saved through Deadbolt are in the vault (${after.out.trim().split("\n").length})`)
  } catch (err) {
    check(false, `passkeys threw: ${(err as Error).message.split("\n")[0]}`)
    await diagnose(run, page, "passkeys")
  } finally {
    await close(run)
    store.cli("debug", "daemon", "stop")
    await rm(store.dir, { recursive: true, force: true })
  }
}

/**
 * Agent-triggered browser sign-in (`deadbolt browser-fill`, docs/browser-fill.md)
 * against a real throwaway daemon, `deadbolt browser-host`, and `deadbolt debug approve`:
 * refuses when no sign-in form shows, honors denial on the card, stops at an
 * SMS-delivered code step without writing vault TOTP, and completes a 3-step
 * email + password + authenticator TOTP sign-in with zero secrets on stdout/stderr.
 */
async function browserFill() {
  if (!deadbolt) return void console.log("skip: browserFill needs --deadbolt <path to the deadbolt binary>")
  const store = await deadboltStore()
  const init = store.cli("init", "--device-name", "e2e")
  if (!check(init.ok, "browserFill: a throwaway store is set up")) return void console.log(init.out)
  const SECRET_PW = "correct horse"
  const SECRET_OTP = "JBSWY3DPEHPK3PXP"
  const added = store.cli(
    "new",
    "login",
    "--name",
    "Acme",
    "username=alex@acme.test",
    `url=${site}/flow/nav`,
    `password=${SECRET_PW}`,
    `otp=${SECRET_OTP}`,
  )
  if (!check(added.ok, "browserFill: synthetic Acme login saved")) return void console.log(added.out)
  const runCli = async (...args: string[]) => {
    const child = Bun.spawn([deadbolt!, ...args], {
      env: { ...process.env, ...store.env },
      stdin: "ignore",
      stdout: "pipe",
      stderr: "pipe",
    })
    const [out, err, code] = await Promise.all([
      new Response(child.stdout).text(),
      new Response(child.stderr).text(),
      child.exited,
    ])
    return { code, out, err }
  }
  const run = await launch({ realHost: store.env, offerToSignIn: "default" })
  const page = await run.context.newPage()
  try {
    await page.goto(site)
    if (!(await connectBrowser(run, store, site))) return

    // 1. No login form on the page: refused with `no_tab` before prompting.
    await page.goto(`${site}/home`)
    await Bun.sleep(400)
    const noTab = await runCli("browser-fill", "--origin", site, "--purpose", "check home", "--json")
    const noTabJson = JSON.parse(noTab.out)
    check(
      noTab.code === 1 && noTabJson.state === "refused" && noTabJson.reason === "no_tab",
      `browserFill: non-login page refuses with no_tab (${noTab.out.trim()})`,
    )

    // 2. SMS-delivered 2FA step: fills email + password, stops at SMS step as `needs_2fa` (`delivered_code`), never fills TOTP.
    await page.goto(`${site}/flow/nav?sms`)
    await formFound(page)
    const smsApprover = await store.approve()
    try {
      const sms = await runCli("browser-fill", "--origin", site, "--purpose", "sms check", "--wait", "--json")
      await Promise.race([smsApprover.card, Bun.sleep(15_000).then(() => null)])
      const smsJson = JSON.parse(sms.out)
      check(
        sms.code === 0 && smsJson.state === "needs_2fa" && smsJson.reason === "delivered_code",
        `browserFill: SMS step settles as needs_2fa / delivered_code (${sms.out.trim()})`,
      )
      const digits = await Promise.all([1, 2, 3, 4, 5, 6].map((i) => page.inputValue(`#d${i}`).catch(() => "")))
      check(digits.every((d) => d === ""), `browserFill: vault TOTP is never written into SMS boxes (${digits.join("")})`)
    } finally {
      smsApprover.kill()
    }

    // 3. Full 3-step sign-in (email -> password -> authenticator TOTP -> /flow/done) with zero secrets on stdout/stderr.
    await page.goto(`${site}/flow/nav`)
    await formFound(page)
    const approver = await store.approve()
    let requestId = ""
    try {
      const ok = await runCli("browser-fill", "--origin", site, "--purpose", "open acme dashboard", "--wait", "--json")
      const card = await Promise.race([approver.card, Bun.sleep(15_000).then(() => null)])
      check(
        !!card && (card.confirm as Record<string, unknown>)?.allow === "Sign in" && String(card.purpose).includes("open acme dashboard"),
        "browserFill: approval card shows Sign in and the caller's purpose",
      )
      const combined = `${ok.out}\n${ok.err}`
      check(
        ![SECRET_PW, SECRET_OTP, "alex@acme.test", "Acme"].some((s) => combined.includes(s)),
        "browserFill: output contains zero secrets, titles or usernames",
      )
      const okJson = JSON.parse(ok.out)
      requestId = String(okJson.request ?? "")
      check(
        ok.code === 0 && okJson.state === "signed_in",
        `browserFill: 3-step TOTP sign-in settles as signed_in (${ok.out.trim()})`,
      )
      check(
        page.url().includes("/flow/done") && (await page.locator("body").innerText()).includes("Signed in as alex@acme.test"),
        `browserFill: tab landed signed in on /flow/done (${page.url()})`,
      )
    } finally {
      approver.kill()
    }

    if (requestId) {
      const st = await runCli("browser-fill-status", requestId, "--json")
      check(st.code === 0 && JSON.parse(st.out).state === "signed_in", "browserFill: browser-fill-status reports signed_in")
    }

    // 4. Re-asking on the now-signed-in tab refuses with `already_signed_in` before prompting.
    const already = await runCli("browser-fill", "--origin", site, "--purpose", "again", "--json")
    const alreadyJson = JSON.parse(already.out)
    check(
      already.code === 1 && alreadyJson.state === "refused" && alreadyJson.reason === "already_signed_in",
      `browserFill: signed-in tab refuses with already_signed_in (${already.out.trim()})`,
    )

    // 5. Sign out, then deny the approval card: refused with `denied` (exit 4), nothing written, and 1m anti-spam cooldown holds.
    await page.locator("a", { hasText: "Sign out" }).click()
    await formFound(page)
    const denier = await store.approve(true)
    try {
      const denied = await runCli("browser-fill", "--origin", site, "--purpose", "denied sign-in", "--json")
      await Promise.race([denier.card, Bun.sleep(10_000).then(() => null)])
      const deniedJson = JSON.parse(denied.out)
      check(
        denied.code === 4 && deniedJson.state === "refused" && deniedJson.reason === "denied",
        `browserFill: denying the card refuses with denied (${denied.out.trim()})`,
      )
      check((await page.inputValue("#email")) === "", "browserFill: a denied sign-in leaves the form untouched")
    } finally {
      denier.kill()
    }
    const cooled = await runCli("browser-fill", "--origin", site, "--purpose", "retry during cooldown", "--json")
    const cooledJson = JSON.parse(cooled.out)
    check(
      cooled.code === 4 && cooledJson.state === "refused" && cooledJson.reason === "denied",
      `browserFill: 1-minute denial cooldown refuses immediate retry without raising a card (${cooled.out.trim()})`,
    )

    // 6. Cross-origin framed 2-step login (`appstoreconnect.apple.test` embedding `idmsa.apple.test`):
    //    refuses framed non-sign-in confirmation, stops cleanly at framed SMS 2FA, and completes the 2-step sign-in to `signed_in`.
    const appleTop = `http://appstoreconnect.apple.test:${server.port}`
    const addedFramed = store.cli(
      "new",
      "login",
      "--name",
      "ApplePortal",
      "username=alex@acme.test",
      `url=http://apple.test:${server.port}`,
      `password=${SECRET_PW}`,
      `otp=${SECRET_OTP}`,
    )
    check(addedFramed.ok, "browserFill: synthetic framed login saved")
    const openFramed = async (query = "", path = "/appleauth/auth/signin") => {
      await run.worker.evaluate(() => void (globalThis as unknown as { __seen: string[] }).__seen.splice(0))
      await page.goto(`${appleTop}/apple/login${query}`)
      const inner = await until(`framed login iframe loads (${query || "signin"})`, () => page.frames().find((f) => f.url().includes(path)) ?? null)
      if (inner) {
        await until(
          `framed login reports db:page (${path})`,
          async () => (await run.worker.evaluate(() => (globalThis as unknown as { __seen: string[] }).__seen)).some((s) => s.startsWith("db:page@") && s.endsWith(path)),
          15_000,
        )
      }
      return inner
    }

    // 6a. Framed non-sign-in confirmation ("Delete your account" inside cross-origin iframe): preflight refuses with `no_tab`.
    const confirmFrame = await openFramed("?confirm", "/flow/confirm")
    if (confirmFrame) {
      const framedNoSignIn = await runCli("browser-fill", "--origin", appleTop, "--purpose", "framed delete check", "--json")
      const framedNoSignInJson = JSON.parse(framedNoSignIn.out)
      check(
        framedNoSignIn.code === 1 && framedNoSignInJson.state === "refused" && framedNoSignInJson.reason === "no_tab",
        `browserFill: framed non-sign-in confirmation refuses before prompting (${framedNoSignIn.out.trim()})`,
      )
      check((await confirmFrame.inputValue("#email")) === "" && (await confirmFrame.inputValue("#password")) === "", "browserFill: framed non-sign-in form is left untouched")
    }

    // 6b. Framed 2-step login hitting SMS/device 2FA inside the cross-origin iframe: settles as `needs_2fa` (`delivered_code`), never writes TOTP.
    const smsFrame = await openFramed("?sms")
    if (smsFrame) {
      const framedSmsApprover = await store.approve()
      try {
        const framedSms = await runCli("browser-fill", "--origin", appleTop, "--purpose", "framed sms check", "--wait", "--json")
        await Promise.race([framedSmsApprover.card, Bun.sleep(15_000).then(() => null)])
        const framedSmsJson = JSON.parse(framedSms.out)
        check(
          framedSms.code === 0 && framedSmsJson.state === "needs_2fa" && framedSmsJson.reason === "delivered_code",
          `browserFill: framed 2-step SMS prompt settles as needs_2fa / delivered_code (${framedSms.out.trim()})`,
        )
        check((await smsFrame.inputValue("#sms_code").catch(() => "")) === "", "browserFill: vault TOTP is never written into a framed SMS box")
      } finally {
        framedSmsApprover.kill()
      }
    }

    // 6c. Full cross-origin framed 2-step sign-in (username -> Continue -> sliding password -> Continue -> redirect to /apple/apps).
    const signinFrame = await openFramed()
    if (signinFrame) {
      const framedApprover = await store.approve()
      try {
        const framedOk = await runCli("browser-fill", "--origin", appleTop, "--purpose", "open app portal", "--wait", "--json")
        await Promise.race([framedApprover.card, Bun.sleep(15_000).then(() => null)])
        const framedCombined = `${framedOk.out}\n${framedOk.err}`
        check(
          ![SECRET_PW, SECRET_OTP, "alex@acme.test", "ApplePortal"].some((s) => framedCombined.includes(s)),
          "browserFill: framed output contains zero secrets, titles or usernames",
        )
        const framedOkJson = JSON.parse(framedOk.out)
        check(
          framedOk.code === 0 && framedOkJson.state === "signed_in",
          `browserFill: cross-origin framed 2-step sign-in settles as signed_in (${framedOk.out.trim()})`,
        )
        check(
          page.url().includes("/apple/apps?u=alex%40acme.test") && (await page.locator("body").innerText()).includes("Signed in as alex@acme.test"),
          `browserFill: framed sign-in redirected top tab to /apple/apps (${page.url()})`,
        )
      } finally {
        framedApprover.kill()
      }
    }
  } catch (err) {
    check(false, `browserFill threw: ${(err as Error).message.split("\n")[0]}`)
    await diagnose(run, page, "browserFill")
  } finally {
    await close(run)
    store.cli("debug", "daemon", "stop")
    await rm(store.dir, { recursive: true, force: true })
  }
}

async function verifyAssertion(response: any, expectedChallenge: string, credential: WebAuthnCredential, how: string) {
  const v = await verifyAuthenticationResponse({ response, expectedChallenge, expectedOrigin: site, expectedRPID: "localhost", credential, requireUserVerification: false }).catch((e) => {
    check(false, `${how} assertion verifies: ${e.message}`)
    return null
  })
  if (v) check(v.verified && !v.authenticationInfo.userVerified, `@simplewebauthn/server verifies the ${how} assertion (no UV without Touch ID)`)
}

// ---- Addresses and cards ------------------------------------------------------------

/** The frame of the page whose URL starts with `prefix`, once it has reported its identity or card fields. */
async function formsFound(run: Run, page: Page, path: string) {
  await until(`the forms on ${path} are found`, () => run.worker.evaluate((p) => (globalThis as unknown as { __seen: string[] }).__seen.some((s) => s.startsWith("db:forms-page@") && s.endsWith(p)), path), 15_000)
}

/** Clicks a field (in `frame`, or the page) and waits for the forms menu, at rest. */
async function formsMenu(run: Run, page: Page, selector: string, path: string, frame?: Frame) {
  await formsFound(run, page, path)
  await (frame ?? page).click(selector)
  const menu = await until(`forms menu on ${selector}`, async () => {
    const f = extensionFrame(page, "menu.html")
    return f && (await f.locator("button.row").count()) > 0 ? f : null
  }, 15_000)
  if (menu) await settled(menu)
  return menu
}

/** Picks the row with `text` with the pointer, and waits for the pill to say how it went. */
async function pickRow(menu: Frame, text: string) {
  await menu.locator("button.row", { hasText: text }).first().click()
  return until(`the pill settles after picking ${text}`, async () => {
    if (await menu.locator(".pill.ok").count().catch(() => 0)) return "ok"
    if (await menu.locator(".pill.failed").count().catch(() => 0)) {
      console.log(`  the pill says: ${await menu.locator(".pill .pill-label").getAttribute("title").catch(() => "?")}`)
      return "failed"
    }
    return null
  }, 15_000)
}

const formFills = async (run: Run) => (await hostLog(run)).filter((r) => r.type === "fill-form") as Array<{ ref: string; fields: string[]; origin: string }>
const formSaves = async (run: Run) => (await hostLog(run)).filter((r) => r.type === "save-form") as Array<{ kind: string; ref?: string; fields: Record<string, string> }>
/** Fields as one JSON, keys sorted, to compare whatever order they were written in. */
const sorted = (o: Record<string, string> | undefined) => JSON.stringify(Object.entries(o ?? {}).sort(([a], [b]) => a.localeCompare(b)))

/** Types into each field by id, as a person would (trusted input). */
async function typeIn(page: Page | Frame, values: Record<string, string>) {
  for (const [id, text] of Object.entries(values)) await page.fill(`#${id}`, text)
}

/** The card or identity offer in the page: its title and what it names. */
async function formOffer(page: Page, what: string) {
  const offer = await saveSurface(page, what)
  if (!offer) return null
  return {
    offer,
    title: await offer.locator(".offer-title").textContent(),
    user: await offer.locator(".offer-user").textContent(),
    site: await offer.locator(".band .site").textContent(),
  }
}

/** Opens the offer on approach (a still of it open, as `still`), presses Save, and waits for its Saved pill and for it to go. */
async function acceptForm(page: Page, offer: Frame, still: string) {
  await Bun.sleep(500)
  await offer.locator(".offer-row").hover()
  await until("the offer opens on approach", async () => (await frameBox(offer)).height > 90)
  await settled(offer)
  await shotAround(page, still, offer)
  await offer.locator(".offer-row .btn.primary").click()
  const saved = !!(await until("the offer folds into its Saved pill", async () => (await offer.locator(".pill.ok").count().catch(() => 0)) > 0))
  await until("the pill goes", () => !extensionFrame(page, "menu.html"), 8000)
  return saved
}

/** No offer shows in the page, nor badges the toolbar button, for a few seconds after a submit. */
async function noOffer(run: Run, page: Page) {
  await Bun.sleep(4000)
  return !extensionFrame(page, "menu.html") && (await badge(run)) === ""
}
const values = (page: Page | Frame, ids: string[]) => Promise.all(ids.map((id) => page.inputValue(`#${id}`)))

/** A shipping address with tokens and a card with its expiry in one box, in the light and dark themes, with stills of both menus. */
async function formsSurface(scheme: Scheme) {
  const run = await launch({ scheme })
  const page = await run.context.newPage()
  try {
    await page.goto(`${site}/forms/tokens`)
    const menu = await formsMenu(run, page, "#ship-name", "/forms/tokens")
    if (menu) {
      check((await menu.locator(".row .title").allTextContents()).join(",") === "Home,Work", "an address field lists the identities")
      const sub = await menu.locator(".row .sub").first().textContent()
      // The email sits below the fold in the same form: the pick scrolls to it (see offScreen), so it counts.
      check(sub === "Fills name, email, phone, address · Alex Mercer · 123 Main St, Brooklyn", `with what each fills and its summary (${sub})`)
      await shotAround(page, `forms-address-${scheme}`, menu, "#ship-name")
      check((await pickRow(menu, "Home")) === "ok", "picking an identity says Filled")
      const got = await values(page, ["ship-name", "ship-a1", "ship-a2", "ship-city", "ship-state", "ship-zip", "ship-country", "ship-tel"])
      check(JSON.stringify(got) === JSON.stringify(["Alex Mercer", "123 Main St", "Apt 4", "Brooklyn", "NY", "11201", "US", "+14155550123"]), `the whole address fills, selects included (${got.join(" | ")})`)
      const skipped = await values(page, ["ship-org", "ship-a3"])
      check(skipped.every((v) => !v), `a tiny field and a covered one get nothing (${skipped.join(" | ")})`)
      check((await page.inputValue("#ship-email")) === "alex@acme.test", "one below the fold in the same form is scrolled to and filled")
      check((await page.evaluate(() => scrollY)) === 0, "and the page is scrolled back where it was")
      const asked = (await formFills(run))[0]
      check(!!asked && !asked.fields.includes("number") && !asked.fields.includes("birthday") && asked.fields.includes("phone"), `fill-form asks only for what the fields need (${asked?.fields.join(",")})`)
    }

    await page.goto(`${site}/forms/card-single`)
    const cards = await formsMenu(run, page, "#cc", "/forms/card-single")
    if (cards) {
      check((await cards.locator(".row .title").first().textContent()) === "Visa ••4242 · 08/28", "a card field lists cards as brand, last digits and expiry")
      check((await footText(cards)) === "Deadbolt may ask for Touch ID.", "and says Touch ID may be asked")
      await shotAround(page, `forms-card-${scheme}`, cards, "#cc")
      check((await pickRow(cards, "Visa")) === "ok", "picking a card says Filled")
      const got = await values(page, ["cc", "exp", "cvc", "holder"])
      check(JSON.stringify(got) === JSON.stringify(["4242 4242 4242 4242", "08 / 28", "123", "Alex Mercer"]), `the card fills: spaced number, MM / YY, code, name (${got.join(" | ")})`)
    }

    // What the user types by hand is offered once the submit went through,
    // in the corner: a new card, then the same card with a new expiry.
    const logs: string[] = []
    run.context.on("console", (m) => logs.push(m.text()))
    page.on("console", (m) => logs.push(m.text()))
    await newTurn(run)
    await page.goto(`${site}/forms/pay`)
    await formsFound(run, page, "/forms/pay")
    await typeIn(page, { holder: "Ada Lovelace", cc: "4000 0566 5566 5556", exp: "09 / 30", cvc: "737" })
    await page.press("#cvc", "Enter")
    await page.waitForURL("**/forms/thanks")
    let offer = await formOffer(page, "the card offer shows on the thank-you page")
    if (offer) {
      check(offer.title === "Save card?", `a card typed by hand is offered (${offer.title})`)
      check(offer.user === "Visa •••• 5556" && offer.site === "localhost", `as its brand and last four digits only, with the site (${offer.user})`)
      await Bun.sleep(500)
      await shotAround(page, `forms-save-card-${scheme}`, offer.offer)
      check(await acceptForm(page, offer.offer, `forms-save-card-open-${scheme}`), "Save in the page saves the card")
      const saved = (await formSaves(run)).find((r) => r.kind === "card" && !r.ref)
      check(sorted(saved?.fields) === sorted({ number: "4000056655665556", expiry: "2030-09", cardholder: "Ada Lovelace", brand: "Visa" }), `with its number, expiry, name and brand, never its security code (${Object.keys(saved?.fields ?? {}).join(",")})`)
      // As a value, not any "737" inside an id or a timestamp.
      check(!/(?<![\w.+/=-])737(?![\w.+/=-])/.test(JSON.stringify(await hostLog(run))), "the security code went nowhere")
    }
    await newTurn(run)
    await page.goto(`${site}/forms/pay`)
    await formsFound(run, page, "/forms/pay")
    await typeIn(page, { holder: "Alex Mercer", cc: "4242 4242 4242 4242", exp: "01 / 31", cvc: "123" })
    await page.press("#cvc", "Enter")
    await page.waitForURL("**/forms/thanks")
    offer = await formOffer(page, "the update offer shows")
    if (offer) {
      check(offer.title === "Update card?" && offer.user === "Visa •••• 4242" && offer.site === "localhost", `a saved card with a new expiry is an update (${offer.title} ${offer.user})`)
      check((await offer.offer.locator(".offer-change").textContent()) === "Expires 08/28 → 01/31", "naming the change")
      check((await offer.offer.locator(".offer-row .btn.primary").textContent()) === "Update" && (await offer.offer.locator(".offer-actions .btn.new").textContent()) === "Save as new", "with Update, and Save as new beside Not now")
      await Bun.sleep(500)
      await shotAround(page, `forms-update-card-${scheme}`, offer.offer)
      check(await acceptForm(page, offer.offer, `forms-update-card-open-${scheme}`), "Save updates the card")
      const update = (await formSaves(run)).find((r) => r.kind === "card" && r.ref)
      check(sorted(update?.fields) === sorted({ expiry: "2031-01" }), `only its expiry changes (${sorted(update?.fields)})`)
    }

    // A typed address: a new identity, then Home with a new street.
    await newTurn(run)
    await page.goto(`${site}/forms/ship`)
    await formsFound(run, page, "/forms/ship")
    await typeIn(page, { n: "Ada Lovelace", a1: "1 Main St", city: "Springfield", zip: "12345" })
    await page.selectOption("#country", "US")
    await page.click("button[type=submit]")
    offer = await formOffer(page, "the address offer shows once the form went")
    if (offer) {
      check(offer.title === "Save address?" && offer.user === "1 Main St, Springfield" && offer.site === "localhost", `a typed address is offered (${offer.title} ${offer.user})`)
      await Bun.sleep(500)
      await shotAround(page, `forms-save-address-${scheme}`, offer.offer)
      check(await acceptForm(page, offer.offer, `forms-save-address-open-${scheme}`), "Save keeps the address")
      const identity = (await formSaves(run)).find((r) => r.kind === "identity" && !r.ref)
      check(sorted(identity?.fields) === sorted({ "given-name": "Ada", "family-name": "Lovelace", "address-line1": "1 Main St", city: "Springfield", "postal-code": "12345", country: "US" }), `as a new identity, the name split and the country its code (${sorted(identity?.fields)})`)
    }
    await newTurn(run)
    await page.goto(`${site}/forms/ship`)
    await formsFound(run, page, "/forms/ship")
    await typeIn(page, { n: "Alex Mercer", a1: "5 Oak Ave", city: "Brooklyn", zip: "11215" })
    await page.selectOption("#country", "US")
    await page.click("button[type=submit]")
    offer = await formOffer(page, "the address update shows")
    if (offer) {
      check(offer.title === "Update address?" && offer.user === "Home" && offer.site === "localhost", `a saved identity at a new street is an update of it, by name (${offer.title} ${offer.user})`)
      check((await offer.offer.locator(".offer-row .btn.primary").textContent()) === "Update", "with Update")
      await Bun.sleep(500)
      await shotAround(page, `forms-update-address-${scheme}`, offer.offer)
      check(await acceptForm(page, offer.offer, `forms-update-address-open-${scheme}`), "Save updates the identity")
      const moved = (await formSaves(run)).find((r) => r.kind === "identity" && r.ref)
      check(sorted(moved?.fields) === sorted({ "address-line1": "5 Oak Ave", "postal-code": "11215" }), `with only what changed (${sorted(moved?.fields)})`)
    }
    check(!logs.some((l) => /4000056655665556|4000 0566 5566 5556|\b737\b/.test(l)), "no card number or code in the extension's or the page's logs")
  } catch (err) {
    check(false, `formsSurface threw: ${(err as Error).message.split("\n")[0]}`)
    await diagnose(run, page, "formsSurface")
  } finally {
    await close(run)
  }
}

/** Addresses by labels only (German, split name, selects), and cards with expiry selects and split number boxes. */
async function formsShapes() {
  const run = await launch()
  const page = await run.context.newPage()
  try {
    await page.goto(`${site}/forms/labels`)
    // What the user types themselves stays: the city, typed before the pick.
    await formsFound(run, page, "/forms/labels")
    await page.click("#ort")
    await Bun.sleep(400)
    await page.keyboard.type("Berlin")
    await page.keyboard.press("Escape")
    // The city menu can still have rows during its exit fade. Don't take
    // that retiring frame for the next field's menu.
    await until("the city menu closes", () => !extensionFrame(page, "menu.html"))
    const menu = await formsMenu(run, page, "#vn", "/forms/labels")
    if (menu && (await pickRow(menu, "Home")) === "ok") {
      const got = await values(page, ["vn", "nn", "str", "plz", "ort", "bl", "land"])
      check(JSON.stringify(got) === JSON.stringify(["Alex", "Mercer", "123 Main St", "11201", "Berlin", "NY", "US"]), `a labels-only address fills, the name split, region and country selects matched, the typed city kept (${got.join(" | ")})`)
      await until("the pill goes", () => !extensionFrame(page, "menu.html"), 5000)
      // Another pick replaces what Deadbolt filled, never what was typed.
      const again = await formsMenu(run, page, "#vn", "/forms/labels")
      if (again && (await pickRow(again, "Work")) === "ok") {
        const next = await values(page, ["str", "plz", "ort", "bl"])
        check(JSON.stringify(next) === JSON.stringify(["1 Market St", "94105", "Berlin", "CA"]), `picking another identity replaces Deadbolt's values, not the user's (${next.join(" | ")})`)
      } else check(false, "a second pick fills")
    } else check(false, "the labels-only address fills")

    await page.goto(`${site}/forms/card-selects`)
    const selects = await formsMenu(run, page, "#cc", "/forms/card-selects")
    if (selects && (await pickRow(selects, "Visa")) === "ok") {
      const got = await values(page, ["cc", "mm", "yy", "cvv"])
      check(JSON.stringify(got) === JSON.stringify(["4242424242424242", "08", "2028", "123"]), `expiry month and year selects fill (${got.join(" | ")})`)
    } else check(false, "the card with expiry selects fills")

    await page.goto(`${site}/forms/card-split`)
    const split = await formsMenu(run, page, "#b1", "/forms/card-split")
    if (split && (await pickRow(split, "Visa")) === "ok") {
      const got = await values(page, ["b1", "b2", "b3", "b4", "cvv"])
      check(JSON.stringify(got) === JSON.stringify(["4242", "4242", "4242", "4242", "123"]), `a card number split over four boxes fills each (${got.join(" | ")})`)
    } else check(false, "the split card number fills")

    // A card Deadbolt filled and nobody changed offers nothing on submit.
    await page.goto(`${site}/forms/pay`)
    const filledCard = await formsMenu(run, page, "#cc", "/forms/pay")
    if (filledCard && (await pickRow(filledCard, "Visa")) === "ok") {
      await until("the pill goes", () => !extensionFrame(page, "menu.html"), 5000)
      await page.press("#cvc", "Enter")
      await page.waitForURL("**/forms/thanks")
      check((await noOffer(run, page)) && !(await formSaves(run)).length, "a card Deadbolt filled and nobody changed offers nothing")
    } else check(false, "the card fills on the checkout")
    // Nor is anything typed on a site saving is off for kept or looked up.
    await run.worker.evaluate(() => chrome.storage.local.set({ neverSave: ["localhost"] }))
    await page.goto(`${site}/forms/pay`)
    await formsFound(run, page, "/forms/pay")
    const lists = (await hostLog(run)).filter((r) => r.type === "forms").length
    await typeIn(page, { holder: "Ada Lovelace", cc: "4000 0566 5566 5556", exp: "09 / 30", cvc: "737" })
    await page.press("#cvc", "Enter")
    await page.waitForURL("**/forms/thanks")
    check((await noOffer(run, page)) && (await hostLog(run)).filter((r) => r.type === "forms").length === lists, "Never for this site: a typed card is neither offered nor looked up")
    await run.worker.evaluate(() => chrome.storage.local.set({ neverSave: [] }))

    // Only a real button submits: an element that only says it's a button doesn't.
    const captures = () => run.worker.evaluate(() => (globalThis as unknown as { __seen: string[] }).__seen.filter((s) => s.startsWith("db:form-capture@")).length)
    await page.goto(`${site}/forms/ship-spa`)
    await formsFound(run, page, "/forms/ship-spa")
    const before = await captures()
    await typeIn(page, { n: "Ada Lovelace", a1: "1 Main St", city: "Springfield", zip: "12345" })
    await page.click("#fake")
    check((await noOffer(run, page)) && (await captures()) === before, "a role=button wrapper's click isn't a submit")
    await page.goto(`${site}/forms/ship-spa`)
    await formsFound(run, page, "/forms/ship-spa")
    await typeIn(page, { n: "Ada Lovelace", a1: "1 Main St", city: "Springfield", zip: "12345" })
    await page.click("#real")
    const spa = await formOffer(page, "a real button beside the fields submits them")
    check(spa?.title === "Save address?", `a real button beside fields with no form submits them (${spa?.title})`)
    await clearBadge(run)
    await run.worker.evaluate(() => chrome.storage.session.remove("opened:localhost"))

    // A swapped email isn't written into the saved identity: only the phone the user typed is.
    await page.goto(`${site}/forms/contact`)
    await formsFound(run, page, "/forms/contact")
    await typeIn(page, { n: "Alex Mercer", em: "alex@acme.test", tel: "+1 415 555 0199" })
    await page.click("button[type=submit]")
    const contact = await formOffer(page, "the contact update shows")
    if (contact) {
      check(contact.title === "Update phone?" && contact.user === "Home" && contact.site === "localhost", `the update names only what the user changed (${contact.title} ${contact.user})`)
      check(await acceptForm(page, contact.offer, "forms-update-phone-light"), "Update saves it")
      const written = (await formSaves(run)).find((r) => r.kind === "identity" && r.ref)
      check(sorted(written?.fields) === sorted({ phone: "+1 415 555 0199" }), `the page's swapped email isn't written (${sorted(written?.fields)})`)
    }
    await run.worker.evaluate(() => chrome.storage.session.remove("opened:localhost"))

    // An email planted where nobody sees it isn't saved with a new address.
    await page.goto(`${site}/forms/ship-planted`)
    await formsFound(run, page, "/forms/ship-planted")
    await typeIn(page, { n: "Ada Planted", a1: "9 Elm St", city: "Springfield", zip: "12345" })
    await page.click("button[type=submit]")
    const planted = await formOffer(page, "the planted page's address shows")
    if (planted && (await acceptForm(page, planted.offer, "forms-save-planted-light"))) {
      const kept = (await formSaves(run)).find((r) => r.kind === "identity" && !r.ref && r.fields["given-name"] === "Ada")
      check(!!kept && !("email" in kept.fields) && !JSON.stringify(kept.fields).includes("attacker"), `a hidden planted email isn't saved (${Object.keys(kept?.fields ?? {}).join(",")})`)
    } else check(false, "the planted page's address is offered and saved")
  } catch (err) {
    check(false, `formsShapes threw: ${(err as Error).message.split("\n")[0]}`)
    await diagnose(run, page, "formsShapes")
  } finally {
    await close(run)
  }
}

/**
 * A card into a payment provider's cross-origin frame (Stripe, on its
 * e2e alias): the menu opens in the top page under the frame's field,
 * names both, and the card goes into the frame and the page's own name
 * box. An unknown cross-origin frame gets no menu and no card.
 */
async function formsFrames() {
  // The provider's frame keeps what's typed only in a secure context, as a real provider's https frame is.
  const run = await launch({ secure: [`http://js.stripe.test:${server.port}`] })

  const page = await run.context.newPage()
  try {
    await page.goto(`${site}/forms/stripe`)
    const frame = await until("the Stripe frame loads", () => page.frames().find((f) => f.url().includes("js.stripe.test")) ?? null)
    if (frame) {
      const menu = await formsMenu(run, page, "#cardnumber", "/forms/card-frame", frame)
      if (menu) {
        check(menu.parentFrame() === page.mainFrame(), "a field in the provider's frame opens the menu in the top page")
        check(((await menu.locator("#site").textContent()) ?? "").trim() === "Into Stripe on localhost", "the menu names the provider and the site")
        await shotAround(page, "forms-card-frame-light", menu, "#pay")
        const box = await (await menu.frameElement()).boundingBox()
        const field = await page.locator("#pay").boundingBox()
        check(!!box && !!field && box.y > field.y && box.y < field.y + field.height, "under the frame's field")
        check((await pickRow(menu, "Visa")) === "ok", "picking the card says Filled")
        const got = await values(frame, ["cardnumber", "exp-date", "cvc"])
        check(JSON.stringify(got) === JSON.stringify(["4242424242424242", "08 / 28", "123"]), `the card fills into the provider's frame (${got.join(" | ")})`)
        check((await page.inputValue("#holder")) === "", "but not the page's own name-on-card box: one pick, one party")
        const asked = (await formFills(run)).at(-1)
        check(JSON.stringify(asked?.fields.sort()) === JSON.stringify(["cvv", "expiry", "number"]), `fill-form asks only for the provider frame's fields (${asked?.fields.join(",")})`)
        await until("the pill goes", () => !extensionFrame(page, "menu.html"), 5000)
        // From the page's own field: the page only, never the provider's frame.
        // (Emptied first: focus going into a frame of the page puts the menu away.)
        await frame.fill("#cardnumber", "")
        const own = await formsMenu(run, page, "#holder", "/forms/stripe")
        if (own) {
          check(((await own.locator("#site").textContent()) ?? "").trim() === "On localhost", "the page's own card menu names only the site")
          check((await pickRow(own, "Visa")) === "ok", "picking the card from the page's field fills")
          check((await page.inputValue("#holder")) === "Alex Mercer", "the page's name-on-card box")
          check((await frame.inputValue("#cardnumber")) === "", "and nothing goes into the provider's frame from it")
          check(!(await formFills(run)).at(-1)?.fields.includes("number"), "nor is the number asked for")
        }
      }
    }

    // From the toolbar popup, on the same checkout: the card first, into the provider's frame alone.
    await page.goto(`${site}/forms/stripe`)
    const checkout = await until("the Stripe frame loads again", () => page.frames().find((f) => f.url().includes("js.stripe.test")) ?? null)
    if (checkout) {
      await formsFound(run, page, "/forms/card-frame")
      const p = await popup(run, site, "popup-checkout-light")
      check((await p.locator(".site .section-head .label").allTextContents()).join(",") === "Cards,Logins,Addresses", "on a checkout with no login form, the popup lists cards first, and addresses (no fields for one) last")
      check(((await p.locator("#cards-aside").textContent()) ?? "") === "Into Stripe", "and names the provider the card would go to")
      check((await p.locator(POPUP_TITLE).allTextContents()).join(",") === "alex@acme.test,admin", "the logins under them are only logins")
      check((await p.locator(".btn.primary").count()) === 1 && (await p.locator(".card-row .btn.primary").count()) === 1, "the card's Fill is the one primary button")
      // A copy needs no field: the expiry, as the card shows it.
      const fillsBefore = (await formFills(run)).length
      await p.locator(".card-row .copy-pill", { hasText: "Expiry" }).click()
      // (The fake host can't copy, so it hands the one field back for the popup to; a headless clipboard isn't read here.)
      const copyAsk = await until("the host is asked for the expiry", async () => (await formFills(run)).slice(fillsBefore).at(-1) ?? null)
      check(JSON.stringify(copyAsk?.fields) === JSON.stringify(["expiry"]) && copyAsk?.origin === site, `a copy asks the host for that one field, for the page's origin (${copyAsk?.fields.join(",")})`)
      await p.locator(".card-row .btn.primary").click()
      // (The code is written last, a beat after the number: reading at the number's arrival raced it.)
      check(!!(await until("the card fills from the popup", async () => (await checkout.inputValue("#cardnumber")) === "4242424242424242" && (await checkout.inputValue("#cvc")) !== "")), "Fill from the popup puts the card into the provider's frame")
      const got = await values(checkout, ["cardnumber", "exp-date", "cvc"])
      check(JSON.stringify(got) === JSON.stringify(["4242424242424242", "08 / 28", "123"]), `all of its fields (${got.join(" | ")})`)
      check((await page.inputValue("#holder")) === "", "and not the page's own name-on-card box: one fill, one party")
      const asked = (await formFills(run)).at(-1)
      check(JSON.stringify(asked?.fields.sort()) === JSON.stringify(["cvv", "expiry", "number"]) && asked?.origin === site, `fill-form asks only for the provider frame's fields, for the page's origin (${asked?.fields.join(",")})`)
      await p.close().catch(() => {})
    }

    await page.goto(`${site}/forms/unknown`)
    const evil = await until("the unknown frame loads", () => page.frames().find((f) => f.url().includes("evilpay.test")) ?? null)
    if (evil) {
      await formsFound(run, page, "/forms/unknown")
      await Bun.sleep(1500)
      await evil.click("#cardnumber")
      await Bun.sleep(2500)
      check(!extensionFrame(page, "menu.html"), "an unknown cross-origin card frame opens no menu")
      // A card picked from the page's own field doesn't go into it either.
      const menu = await formsMenu(run, page, "#holder", "/forms/unknown")
      check(!!menu && !((await menu.locator("#site").textContent()) ?? "").includes("Into"), "the page's own card menu names no provider")
      if (menu) check((await pickRow(menu, "Visa")) === "ok", "picking the card fills the page's own field")
      check((await page.inputValue("#holder")) === "Alex Mercer", "the page's name-on-card box fills")
      const got = await values(evil, ["cardnumber", "exp-date", "cvc"])
      check(got.every((v) => !v), "nothing goes into the unknown frame")
      const last = (await formFills(run)).at(-1)
      check(!!last && !last.fields.includes("number") && !last.fields.includes("cvv"), `and its number and code are never asked for (${last?.fields.join(",")})`)
    }

    // A card typed into the provider's frame and the name typed in the page:
    // one offer, once the checkout went through.
    await newTurn(run)
    await page.goto(`${site}/forms/stripe-pay`)
    const pay = await until("the Stripe frame loads", () => page.frames().find((f) => f.url().includes("js.stripe.test")) ?? null)
    if (pay) {
      await formsFound(run, page, "/forms/card-frame")
      await page.fill("#holder", "Ada Lovelace")
      await typeIn(pay, { cardnumber: "4000 0566 5566 5556", "exp-date": "09 / 30", cvc: "737" })
      await page.locator("h1").click()
      await page.click("button[type=submit]")
      await page.waitForURL("**/forms/thanks")
      const offer = await formOffer(page, "the card typed in the provider's frame is offered")
      if (!offer) await diagnose(run, page, "card in a provider's frame")
      if (offer) {
        check(offer.title === "Save card?" && offer.user === "Visa •••• 5556" && offer.site === "localhost", `a card typed in the provider's frame is offered with the page's name, as one card (${offer.title} ${offer.user})`)
        check(await acceptForm(page, offer.offer, "forms-save-card-frame-light"), "and saved")
        const saved = (await formSaves(run)).at(-1)
        check(sorted(saved?.fields) === sorted({ number: "4000056655665556", expiry: "2030-09", cardholder: "Ada Lovelace", brand: "Visa" }), `from both: the number and expiry from the frame, the name from the page (${Object.keys(saved?.fields ?? {}).join(",")})`)
      }
    }

    // A card form that posts to another origin: nothing typed in it is offered.
    await newTurn(run)
    const saves = (await formSaves(run)).length
    await page.goto(`${site}/forms/pay-away`)
    await formsFound(run, page, "/forms/pay-away")
    await typeIn(page, { holder: "Ada Lovelace", cc: "5555 5555 5555 4444", exp: "09 / 30", cvc: "737" })
    await page.press("#cvc", "Enter")
    await until("the form goes", async () => (await page.locator("form").count()) === 0, 5000)
    check((await noOffer(run, page)) && (await formSaves(run)).length === saves, "a card form posting to another origin offers nothing")
  } catch (err) {
    check(false, `formsFrames threw: ${(err as Error).message.split("\n")[0]}`)
    await diagnose(run, page, "formsFrames")
  } finally {
    await close(run)
  }
}

/** A card's number waits on Touch ID: it fills once the daemon answers, and nothing fills when Touch ID is turned down. */
async function formsTouchId() {
  const slow = await launch({ fillDelay: 1.5 })
  const page = await slow.context.newPage()
  try {
    await page.goto(`${site}/forms/card-single`)
    const menu = await formsMenu(slow, page, "#cc", "/forms/card-single")
    if (menu) {
      await menu.locator("button.row").first().click()
      check(!!(await until("the pill waits while Touch ID is asked", async () => (await menu.locator(".pill:not(.ok):not(.failed)").count().catch(() => 0)) > 0 && (await page.inputValue("#cc")) === "", 3000)), "the pill says Filling… while the daemon asks for Touch ID")
      check(!!(await until("the card fills once verified", async () => (await page.inputValue("#cc")) !== "", 8000)), "the card fills once Touch ID is answered")
    }
  } catch (err) {
    check(false, `formsTouchId threw: ${(err as Error).message.split("\n")[0]}`)
    await diagnose(slow, page, "formsTouchId")
  } finally {
    await close(slow)
  }
  const denied = await launch({ touchId: "deny" })
  const page2 = await denied.context.newPage()
  try {
    await page2.goto(`${site}/forms/card-single`)
    const menu = await formsMenu(denied, page2, "#cc", "/forms/card-single")
    if (menu) {
      check((await pickRow(menu, "Visa")) === "failed", "Touch ID turned down: the pill says it couldn't fill")
      check((await menu.locator(".pill .pill-label").getAttribute("title").catch(() => "")) === "Touch ID didn't confirm it's you. Nothing was filled.", "and why")
      const got = await values(page2, ["cc", "exp", "cvc", "holder"])
      check(got.every((v) => !v), "and nothing is written, not even the name")
    }
  } catch (err) {
    check(false, `formsTouchId (denied) threw: ${(err as Error).message.split("\n")[0]}`)
    await diagnose(denied, page2, "formsTouchId")
  } finally {
    await close(denied)
  }
}

type Verdict = { type: string; frame: number; url: string; kind?: string | null; roles?: string[]; loginish?: boolean }
const verdicts = (run: Run, url: string) =>
  run.worker.evaluate((url) => ((globalThis as unknown as { __verdicts: Verdict[] }).__verdicts ?? []).filter((v) => v.url === url), url) as Promise<Verdict[]>

/** What the content script makes of each page in DETECT; one check per page. */
async function detection() {
  const run = await launch()
  const page = await run.context.newPage()
  let passed = 0
  try {
    for (const [name, d] of Object.entries(DETECT)) {
      const url = `http://${d.host ?? "localhost"}:${server.port}/detect/${name}`
      await page.goto(url)
      const e = d.expect
      let got = ""
      let ok = false
      if ("frameQuiet" in e) {
        const frameUrl = `http://127.0.0.1:${server.port}${e.frameQuiet}`
        await Bun.sleep(3500)
        const v = await verdicts(run, frameUrl)
        const forms = v.filter((x) => x.type === "db:page" && x.kind)
        got = forms.length ? `the frame reports ${forms[0].kind}` : "the frame reports no form"
        ok = !forms.length
      } else if ("quiet" in e) {
        const quiet = await until(`${name}: the page settles`, async () => (await verdicts(run, url)).find((x) => x.type === "db:quiet" && x.frame === 0), 8000)
        const v = await verdicts(run, url)
        const form = v.find((x) => x.type === "db:page" && x.frame === 0 && x.kind)
        const roles = new Set(v.flatMap((x) => (x.type === "db:page" && x.frame === 0 && x.kind ? (x.roles ?? []) : [])))
        got = form ? `a ${form.kind} form (${[...roles].join(", ")})` : quiet ? `no form, ${quiet.loginish ? "still signing in" : "not a sign-in step"}` : "no verdict"
        ok = !form && !!quiet && quiet.loginish === e.signingIn && !(e.not ?? []).some((r) => roles.has(r))
      } else {
        const form = await until(`${name}: a form is found`, async () => (await verdicts(run, url)).findLast((x) => x.type === "db:page" && x.frame === 0 && x.kind), 8000)
        await Bun.sleep(800)
        const last = (await verdicts(run, url)).findLast((x) => x.type === "db:page" && x.frame === 0) ?? form
        const roles = new Set(last?.roles ?? [])
        got = last?.kind ? `${last.kind} (${[...roles].join(", ")})` : "no form"
        ok = last?.kind === e.kind && ("has" in e ? (e.has ?? []).every((r) => roles.has(r)) && !(e.not ?? []).some((r) => roles.has(r)) : true)
        if (ok && "menu" in e) {
          await page.click(e.menu.off)
          await Bun.sleep(1500)
          const off = !extensionFrame(page, "menu.html")
          await page.click(e.menu.on)
          const on = !!(await until(`${name}: menu on ${e.menu.on}`, () => extensionFrame(page, "menu.html"), 8000))
          got += `, menu on ${e.menu.off}: ${off ? "no" : "yes"}, on ${e.menu.on}: ${on ? "yes" : "no"}`
          ok = off && on
        }
      }
      const want = "frameQuiet" in e ? "no form in the frame" : "quiet" in e ? `no form, ${e.signingIn ? "still signing in" : "not a sign-in step"}` : e.kind
      if (check(ok, `detect ${name}: want ${want}, got ${got}`)) passed++
    }
    passed += await failedSignIns(run, page)
  } catch (err) {
    check(false, `detection threw: ${(err as Error).message.split("\n")[0]}`)
    await diagnose(run, page, "detection")
  } finally {
    console.log(`  detection: ${passed} of ${Object.keys(DETECT).length + 4} pass`)
    await close(run)
  }
}

/**
 * Sign-ins that didn't finish: the password field still showing five seconds
 * after the submit (in place, or posted back), and a typed address before
 * the sign-in finished. None of them offers a save. Returns how many pass,
 * as part of the detection count.
 */
async function failedSignIns(run: Run, page: Page): Promise<number> {
  let passed = 0
  for (const path of ["/fails/spa", "/fails/post"]) {
    await clearBadge(run)
    await signIn(run, page, path, `failed${path.replace(/\W/g, "-")}@acme.test`, "a wrong password")
    await Bun.sleep(6000)
    await page.click("#home")
    await page.waitForURL("**/home")
    await Bun.sleep(5000)
    if (check((await badge(run)) === "", `detect ${path}: a password field still showing after the submit offers nothing`)) passed++
  }
  // A retry four seconds after a wrong password, still on its way when the
  // first submit's five seconds are up: that check is about the first submit.
  await clearBadge(run)
  await signIn(run, page, "/fails/retry", "retry@acme.test", "a wrong password")
  await page.locator("#error").filter({ hasText: "isn't right" }).waitFor()
  await Bun.sleep(4000)
  await page.locator("#password").fill("")
  await page.locator("#password").pressSequentially("the right password")
  await page.click("button[type=submit]")
  await page.waitForURL("**/app/dashboard")
  if (check(!!(await offered(run)), "detect retry: the first submit's failure doesn't end the retry that went through")) passed++
  else await diagnose(run, page, "retry")
  await clearBadge(run)
  await signIn(run, page, "/login", "typed@acme.test", "first step")
  await page.waitForURL("**/mfa")
  await page.goto(`${site}/home`)
  await Bun.sleep(5000)
  if (check((await badge(run)) === "", "detect typed address: going elsewhere by hand mid sign-in offers nothing")) passed++
  return passed
}

/** The lines of every recording, each with its session: what the native host was asked to write. */
async function learnLines(run: Run): Promise<Array<Record<string, unknown>>> {
  return (await hostLog(run)).filter((r) => r.type === "learn").map((r) => ({ session: r.session, ...(r.line as Record<string, unknown>) }))
}

/** The record shortcut, as Chrome would fire it: CDP's key events never reach extension commands, so the e2e build hands the scenario its handler. */
const recordShortcut = (run: Run, prefix = site) =>
  run.worker.evaluate(async (prefix) => {
    for (const t of await chrome.tabs.query({})) {
      const frame = t.id === undefined ? null : await chrome.webNavigation.getFrame({ tabId: t.id, frameId: 0 }).catch(() => null)
      if (frame?.url.startsWith(prefix)) (globalThis as unknown as { __command: (c: string, t: chrome.tabs.Tab) => void }).__command("record", t)
    }
  }, prefix)

/** Popup stills of Record in `scheme`: its row in Settings, recording, and done. Only with --stills. */
async function recordStills(scheme: Scheme) {
  const run = await launch({ scheme, reducedMotion: true })
  const page = await run.context.newPage()
  // The whole popup, at its own width; `settings`: with Settings open.
  const still = async (name: string, settings = false) => {
    const p = await popup(run, site)
    if (settings) {
      await p.locator('.top button[aria-label="Settings"]').click()
      await p.waitForSelector(".settings button.record")
      await p.setViewportSize({ width: POPUP_WIDTH, height: 600 })
    }
    const { width, height } = await p.evaluate(() => document.body.getBoundingClientRect())
    const tall = settings ? 600 : 420
    await p.setViewportSize({ width: Math.ceil(width), height: tall })
    await shot(p, name, { x: 0, y: 0, width: Math.ceil(width), height: Math.min(tall, Math.ceil(height)) })
    await p.close()
  }
  try {
    await page.goto(`${site}/login?next=home`)
    await formFound(page)
    await still(`record-${scheme}-1-settings`, true)
    await recordShortcut(run)
    await until("recording", async () => (await badge(run)) === "REC")
    await page.click("#email")
    await page.keyboard.press("Escape")
    await Bun.sleep(1200)
    await still(`record-${scheme}-2-recording`)
    await recordShortcut(run)
    await until("stopped", async () => (await badge(run)) === "")
    await still(`record-${scheme}-3-done`)
  } finally {
    await close(run)
  }
}

/**
 * Record, from the popup's Settings: on a plain-http page too, where "Learn
 * this site" never showed. The toolbar says REC and the popup "Recording ·
 * 0:0x"; what the user does is logged as steps and a timeline (clicks,
 * named keys, navigations), never what's typed or pasted, while Deadbolt's
 * menu stays away. The shortcut stops it; the popup offers Download and
 * Delete. Then "Never for this site" on an offer: the popup says saving is
 * off, and Turn on undoes it.
 */
async function learnAndNever() {
  if (stills) for (const scheme of ["light", "dark"] as const) await recordStills(scheme)
  const run = await launch()
  const page = await run.context.newPage()
  try {
    // A plain-http page gets no logins, so Learn this site was hidden there.
    await page.goto(`http://intranet.example:${server.port}/login?next=home`)
    const plain = await popup(run, "http://intranet.example")
    check((await plain.locator("button.record").count()) === 0, "the header has no unexplained Record dot")
    await plain.locator('.top button[aria-label="Settings"]').click()
    // Settings renders after the click, and its Record row enables once the popup knows the tab: wait for it rather than count at once.
    const record = await plain.locator(".settings button.record:not([disabled])").waitFor({ timeout: 5000 }).then(() => true, () => false)
    check(record && (await plain.locator(".settings button.record").count()) === 1, "Record is a named row in Settings on a plain-http page, where Learn this site was hidden")
    check(((await plain.locator(".settings .action-row .title").textContent()) ?? "") === "Record this tab", "and says what it records")
    await plain.close()
    const shortcut = (await run.worker.evaluate(() => chrome.commands.getAll())).find((c) => c.name === "record")?.shortcut ?? ""
    check(/^(Alt\+Shift\+[A-Z]|⌥⇧[A-Z])$/.test(shortcut), `the record command has its shortcut (${shortcut || "none"})`)

    // The browser keeps the newest 10 recordings for 7 days: a new one prunes the rest.
    await page.goto(`${site}/login?next=home`)
    await formFound(page)
    const p = await popup(run, site)
    check((await p.locator(".record-bar:not([hidden])").count()) === 0, "no recording, no bar under the header")
    await p.locator('.top button[aria-label="Settings"]').click()
    await p.locator(".settings button.record").click()
    check(!!(await until("the toolbar says REC", async () => (await badge(run)) === "REC")), "Record starts recording the tab, and the toolbar button says REC")
    await p.close().catch(() => {})
    const live = await popup(run, site)
    check(/^Recording · 0:0\d/.test((await live.locator(".record-bar[data-state=on] .record-text").textContent()) ?? ""), "the popup says Recording · 0:0x, with Stop")
    check((await live.locator(".record-bar[data-state=on] button", { hasText: "Stop" }).count()) === 1, "and Stop")
    await live.close()

    // While recording, Deadbolt keeps its menu out of the way: type and paste as a person would.
    await run.context.grantPermissions(["clipboard-read", "clipboard-write"], { origin: site })
    await page.click("#email")
    await page.keyboard.type("learner@acme.test", { delay: 20 })
    check(!(await soon(() => extensionFrame(page, "menu.html"), 1500)), "the inline menu stays away while recording")
    await page.keyboard.press("Tab")
    await page.keyboard.type("typed-by-hand-secret", { delay: 20 })
    await page.evaluate(() => navigator.clipboard.writeText("pasted-clipboard-secret"))
    await page.keyboard.press("ControlOrMeta+A")
    await page.keyboard.press("ControlOrMeta+V")
    check((await page.inputValue("#password")) === "pasted-clipboard-secret", "the paste went into the page")
    await page.click("button[type=submit]")
    await page.waitForURL("**/home")
    await Bun.sleep(1200)
    await recordShortcut(run)
    check(!!(await until("the shortcut stops it", async () => (await badge(run)) === "")), "the shortcut stops recording, and REC goes")
    const logged = await until("the log ends", async () => {
      const got = await learnLines(run)
      return got.some((l) => l.event === "end") ? got : null
    }, 15_000)
    const recorded = logged?.find((l) => l.event === "start" && l.site === "localhost")?.session
    const lines = logged?.filter((l) => l.session === recorded) ?? null
    const events = (lines ?? []).map((l) => l.event)
    check(events[0] === "start" && events.includes("step") && events.includes("timeline") && (lines ?? []).at(-1)?.reason === "stopped", `the log has the start, steps, the timeline and the end (${[...new Set(events)].join(",")})`)
    const timeline = (lines ?? []).filter((l) => l.event === "timeline").flatMap((l) => l.events as Array<{ type: string; key?: string; target?: { id?: string }; frame?: { path: string } }>)
    const has = (f: (e: (typeof timeline)[number]) => boolean) => timeline.some(f)
    check(has((e) => e.type === "click" && e.target?.id === "email") && has((e) => e.type === "pointerdown"), "the timeline has the clicks, with what was clicked")
    check(has((e) => e.type === "key" && e.key === "Tab") && has((e) => e.type === "input" && e.target?.id === "password"), "named keys and typing by shape")
    check(has((e) => e.type === "navigate" && e.frame?.path === "/home"), "and navigations")
    const all = JSON.stringify(lines)
    check(!all.includes("typed-by-hand-secret") && !all.includes("learner@acme.test") && !all.includes("pasted-clipboard-secret"), "and never what was typed or pasted")

    const done = await popup(run, site)
    const said = (await done.locator(".record-bar[data-state=done] .record-text").textContent()) ?? ""
    check(/^Recorded \d+ steps on localhost$/.test(said), `the popup says what was recorded (${said})`)
    const [download] = await Promise.all([done.waitForEvent("download"), done.locator(".record-bar[data-state=done] button", { hasText: "Download" }).click()])
    const file = await readFile((await download.path()) ?? "", "utf8").catch(() => "")
    check(file.includes('"event":"timeline"') && file.includes('"event":"end"') && !file.includes("typed-by-hand-secret") && !file.includes("pasted-clipboard-secret"), "Download hands back the log with its timeline")
    // Downloading is to share it: the recording stays, Delete beside Download.
    await Bun.sleep(1200)
    check((await done.locator(".record-bar[data-state=done] button", { hasText: "Delete" }).count()) === 1, "and keeps it, with Delete next to Download")
    await done.close()

    const again = await popup(run, site)
    await again.locator(".record-bar[data-state=done] button", { hasText: "Delete" }).click()
    await again.getByRole("button", { name: "Delete recording", exact: true }).click()
    check(!!(await until("Delete removes it", async () => (await again.locator(".record-bar[data-state=done]").count()) === 0)), "Delete removes the recording")
    await again.close()
    check((await hostLog(run)).some((r) => r.type === "learn-delete" && r.session === recorded), "and the host deletes its log")

    await signIn(run, page, "/login?next=home", "never@acme.test", "never password")
    await page.waitForURL("**/home")
    if (!(await offered(run, "the sign-in is offered"))) return void (await diagnose(run, page, "never"))
    const { p: o } = await offerIn(run)
    await o.locator(".offer button.link", { hasText: "Never for this site" }).click()
    check(!!(await until("the popup says saving is off", async () => (await o.locator(".saving-off", { hasText: "Saving is off for localhost" }).count()) > 0)), "Never for this site: the popup says saving is off, with Turn on")
    await o.locator(".saving-off button", { hasText: "Turn on" }).click()
    check(!!(await until("Turn on undoes it", async () => (await o.locator(".saving-off", { hasText: "Saving is off" }).count()) === 0)), "Turn on offers to save there again")
    await o.close()
  } catch (err) {
    check(false, `learn and never threw: ${(err as Error).message.split("\n")[0]}`)
    await diagnose(run, page, "learn and never")
  } finally {
    await close(run)
  }
}

// ---- Accessibility ------------------------------------------------------------------

/**
 * Every surface in `scheme`, checked with axe-core (WCAG 2.2 A and AA, with
 * axe's best practices, contrast included): the inline menu as it opens and
 * once the keyboard is in it, the Filled pill, the save offer small and
 * open and the toolbar popup. A surface that axe finds nothing wrong with passes.
 */
async function audited(where: string, target: Page | Frame | null, surface = false) {
  if (!target) return check(false, `axe: ${where} wasn't there to check`)
  const found = await axe(target, surface).catch((e: Error) => [{ id: "axe-threw", impact: "critical", help: e.message, targets: [""], detail: e.message.split("\n")[0] }])
  for (const v of found) console.log(`  axe ${where}: ${describe(v)}`)
  return check(!found.length, `axe finds nothing wrong with ${where}`)
}

/** Where keyboard focus is in the menu's frame: the element's id and role, and the row its list points at. */
const menuFocus = (menu: Frame) =>
  menu.evaluate(() => {
    const el = document.activeElement
    const row = el?.getAttribute("aria-activedescendant")
    return { focused: document.hasFocus(), id: el?.id ?? "", role: el?.getAttribute("role") ?? "", label: el?.getAttribute("aria-label") ?? "", active: row ? (document.getElementById(row)?.textContent ?? "") : "", selected: row ? document.getElementById(row)?.getAttribute("aria-selected") : null }
  })

/** What the menu's frame has said to a screen reader last. */
const spoken = (frame: Frame) => frame.evaluate(() => document.getElementById("live")?.textContent ?? "")

/** Whether keyboard focus in the page is on `selector`. */
const focusedOn = (page: Page, selector: string) => page.evaluate((s) => document.activeElement === document.querySelector(s), selector)

/**
 * Accessibility, in `scheme` (dark also prefers reduced motion): axe-core
 * on every surface and state (see audited), the menu by keyboard alone, and
 * motion that's only fades when reduced motion is asked for.
 */
async function a11y(scheme: Scheme) {
  const reduced = scheme === "dark"
  const run = await launch({ scheme, reducedMotion: reduced })
  const page = await run.context.newPage()
  try {
    await page.goto(`${site}/login`)
    const menu = await menuOn(page)
    await audited(`the menu (${scheme})`, menu, true)
    // The page sees none of the menu's contents, ARIA included.
    const html = await page.evaluate(() => document.documentElement.outerHTML)
    check(!html.includes("alex@acme.test") && !html.includes("Acme admin"), "nothing of the menu's logins is in the page's DOM")
    if (!menu) return
    // ↓ from the field: the list has focus, as a listbox pointing at its active row.
    await page.focus("#email")
    await page.keyboard.press("ArrowDown")
    let at = await until("↓ puts focus on the menu's list", async () => {
      const f = await menuFocus(menu)
      return f.focused && f.role === "listbox" ? f : null
    })
    check(!!at && at.label === "Logins" && at.active.includes("Acme") && at.selected === "true", `the list is a listbox named Logins, its active row the first (${at?.active})`)
    await audited(`the menu with keyboard focus (${scheme})`, menu, true)
    await shotAround(page, `a11y-menu-keyboard-${scheme}`, menu, "#email")
    await page.keyboard.press("ArrowDown")
    at = await menuFocus(menu)
    check(at.active.includes("Acme admin"), `↓ makes the next row the active one (${at.active})`)
    await page.keyboard.press("ArrowUp")
    at = await menuFocus(menu)
    check(at.active.includes("alex@acme.test"), `↑ goes back (${at.active})`)
    // Tab leaves the menu for the field, never into the end of the page; so does Escape.
    await page.keyboard.press("Tab")
    check(!!(await until("Tab closes the menu", () => !extensionFrame(page, "menu.html"), 3000)) && (await focusedOn(page, "#email")), "Tab closes the menu and focus is back in the field")
    for (const key of ["Escape"]) {
      await page.keyboard.press("ArrowDown")
      const again = await until("↓ opens the menu again", async () => {
        const f = extensionFrame(page, "menu.html")
        return f && (await f.locator("button.row").count()) > 0 ? f : null
      })
      if (!again) break
      await settled(again)
      await page.keyboard.press("ArrowDown")
      await until("↓ enters the menu", async () => (await menuFocus(again)).role === "listbox")
      await page.keyboard.press(key)
      check(!!(await until(`${key} closes the menu`, () => !extensionFrame(page, "menu.html"), 3000)) && (await focusedOn(page, "#email")), `${key} closes the menu and focus is back in the field`)
    }
    // ↓ to open, ↓ to enter, Enter to fill: by keyboard alone, said aloud, focus left in the form.
    await page.keyboard.press("ArrowDown")
    const filling = await until("↓ opens the menu", async () => {
      const f = extensionFrame(page, "menu.html")
      return f && (await f.locator("button.row").count()) > 0 ? f : null
    })
    if (filling) {
      await settled(filling)
      await page.keyboard.press("ArrowDown")
      await until("↓ enters the menu", async () => (await menuFocus(filling)).role === "listbox")
      // Every animation that runs in the frame from here on, by what it animates.
      await filling.evaluate(() => {
        const seen = new Set<string>()
        ;(window as unknown as { __animated: Set<string> }).__animated = seen
        const sample = () => {
          for (const a of document.getAnimations()) for (const k of (a.effect as KeyframeEffect | null)?.getKeyframes() ?? []) for (const p of Object.keys(k)) if (!["offset", "easing", "composite", "computedOffset"].includes(p)) seen.add(p)
          setTimeout(sample, 16)
        }
        sample()
      })
      await page.keyboard.press("Enter")
      check(!!(await until("↓ ↓ Enter fills", async () => (await page.inputValue("#password")) === "correct horse")), "the keyboard alone fills: ↓, ↓, Enter")
      check(!!(await until("the fill is said aloud", async () => (await spoken(filling).catch(() => "")) === "Filled", 3000)), "a screen reader hears Filled")
      await audited(`the Filled pill (${scheme})`, filling, true)
      if (reduced) {
        const animated = await filling.evaluate(() => [...(window as unknown as { __animated: Set<string> }).__animated])
        // Fades and colour changes only: nothing moves, scales, blurs or resizes.
        check(animated.every((p) => ["opacity", "color", "backgroundColor", "borderColor"].includes(p)), `with reduced motion the pill only fades (${animated.join(", ") || "nothing animated"})`)
      }
      check(await page.evaluate(() => document.activeElement instanceof HTMLInputElement), "focus is left in the form")
    }
    const p = await popup(run, site)
    await audited(`the popup (${scheme})`, p)
    const monogram = p.locator(".account .avatar").first()
    check(await monogram.evaluate(el => {
      const letter = document.createRange()
      letter.selectNodeContents(el)
      const box = el.getBoundingClientRect()
      const glyph = letter.getBoundingClientRect()
      return Math.abs(glyph.top + glyph.height / 2 - box.top - box.height / 2) < 1.5
    }), "the toolbar's fallback initial stays centred when a site has no icon")
    await p.close()
    await signIn(run, page, "/outcome/login?to=/auth/complete", "a11y@acme.test", "a11y password")
    const surface = await saveSurface(page)
    await Bun.sleep(600)
    await audited(`the save offer (${scheme})`, surface, true)
    if (surface) {
      check(/Save login for localhost\?/.test(await spoken(surface)), "a screen reader hears the offer came")
      await surface.locator(".offer-row").hover()
      await until("the offer opens on approach", async () => (await frameBox(surface)).height > 90)
      await settled(surface)
      await audited(`the open save offer (${scheme})`, surface, true)
      // Escape puts it away, as Not now does.
      await surface.locator(".offer-row .btn.primary").focus()
      // Down, then up once the frame is gone. Focus is inside the offer's
      // frame, which its keydown removes: a keyup sent while that frame is
      // being torn down can wait forever for an answer (CI hung here, on dev
      // too), so it goes to the page once the frame has gone.
      await page.keyboard.down("Escape")
      check(!!(await until("Escape puts the offer away", () => !extensionFrame(page, "menu.html"), 5000)), "Escape puts the offer away")
      await page.keyboard.up("Escape")
      const withOffer = await popup(run, site)
      await audited(`the popup with the offer (${scheme})`, withOffer)
      await withOffer.close()
    }
    // An address field's menu: the band says where a pick goes.
    await page.goto(`${site}/forms/tokens`)
    await audited(`the address menu (${scheme})`, await formsMenu(run, page, "#ship-name", "/forms/tokens"), true)
  } catch (err) {
    check(false, `a11y threw: ${(err as Error).message.split("\n")[0]}`)
    await diagnose(run, page, "a11y")
  } finally {
    await close(run)
  }
}

/** The locked and never-set-up states' surfaces, checked with axe as a11y checks the rest. */
async function a11yStates(scheme: Scheme) {
  for (const status of ["locked", "not-set-up"] as const) {
    const run = await launch(status === "locked" ? { status, scheme } : { host: false, scheme })
    try {
      const page = await run.context.newPage()
      await page.goto(`${site}/login`)
      if (status === "locked") {
        await page.click("#email")
        const menu = await until("the locked menu", async () => {
          const f: Frame | null = extensionFrame(page, "menu.html")
          return f && (await f.locator(".row").count()) > 0 ? f : null
        })
        await Bun.sleep(400)
        await audited(`the locked menu (${scheme})`, menu, true)
      }
      const p = await popup(run, site)
      await audited(`the ${status} popup (${scheme})`, p)
    } catch (err) {
      check(false, `a11y ${status} threw: ${(err as Error).message.split("\n")[0]}`)
    } finally {
      await close(run)
    }
  }
}


/** Standalone IdP chooser entry, popup Fill, narrow corner placement and manual SSO saving. */
async function chooserEntry(mode: "offer" | "popup" | "narrow" | "manual") {
  const run = await launch({ google: true, offerToSignIn: true, scheme: "dark" })
  const page = await run.context.newPage()
  const origin = `http://accounts.google.test:${server.port}`
  const back = `http://www.acme.test:${server.port}/social/done`
  try {
    if (mode === "narrow") await page.setViewportSize({ width: 280, height: 640 })
    await page.goto(`${origin}/o/oauth2/chooser?return=${encodeURIComponent(back)}`)
    const menu = await until("standalone chooser corner offer", async () => {
      const f = extensionFrame(page, "menu.html")
      return f && await f.locator(".universal button.row").count() ? f : null
    })
    check(!!menu, `${mode}: a chooser without a form has a corner offer`)
    if (!menu) return
    await settled(menu)
    if (mode === "narrow") {
      const box = await frameBox(menu)
      check(box.x >= 4 && box.x + box.width <= 280 && box.width <= 272, "280px chooser offer fits wholly inside the viewport")
      await shotAround(page, "chooser-narrow", menu)
      return
    }
    if (mode === "manual") {
      await page.locator('[data-identifier="alex@gmail.com"]').click()
      await page.waitForURL("**/social/done**")
      const saved = await until("manual SSO save offer", async () => {
        const f = extensionFrame(page, "menu.html")
        return f && await f.getByText("Save sign-in?", { exact: true }).count() ? f : null
      }, 10_000)
      check(!!saved, "a manual chooser sign-in offers Save sign-in?")
      if (!saved) await diagnose(run, page, "manual SSO")
      if (saved) {
        await settled(saved)
        check(!!(await saved.locator(".offer-user").textContent())?.includes("Google · alex@gmail.com"), "the offer names the chosen provider account")
        await shotAround(page, "manual-sso-save", saved)
        await page.setViewportSize({ width: 280, height: 640 })
        await until("save offer reflows after narrowing the viewport", async () => {
          const box = await frameBox(saved)
          return box.x >= 4 && box.x + box.width <= 280 && box.width <= 272
        })
        const row = (await saved.locator(".offer-row").boundingBox())!
        await page.mouse.move(row.x + 30, row.y + row.height / 2, { steps: 5 })
        await page.mouse.move(row.x + 60, row.y + row.height / 2 + 1, { steps: 5 })
        await until("narrow save offer expands", async () => (await frameBox(saved)).height > 90)
        await settled(saved)
        const fits = await saved.evaluate(() => [".offer", ".offer-more", ".offer-user", ".offer-actions"].every((selector) => {
          const box = document.querySelector(selector)!.getBoundingClientRect()
          return box.left >= 0 && box.right <= innerWidth + 1
        }))
        check(fits, "expanded Save sign-in details and actions fit a 280px viewport")
        await page.setViewportSize({ width: 900, height: 640 })
        const widened = await until("save offer widens when viewport widens back", async () =>
          await saved.evaluate(() => getComputedStyle(document.documentElement).getPropertyValue("--offer-max").trim() === "360px")
        )
        check(!!widened, "expanded Save sign-in restores --offer-max when viewport widens back")
        await settled(saved)
        await saved.locator(".offer-row .btn.primary").click()
        const writes = await until("saved provider link", async () => (await hostLog(run)).filter((r) => r.type === "save").at(-1))
        check(!!writes?.entry && (writes.entry as { signIn?: { provider?: string } }).signIn?.provider === "google", "Save writes a provider link")
      }
    } else if (mode === "popup") {
      const p = await popup(run, origin)
      const row = p.locator(".account").filter({ hasText: "alex@gmail.com" })
      await row.getByRole("button", { name: /^Sign in/ }).waitFor()
      // A real toolbar popup leaves its tab visible. Keep that property while
      // driving the popup document in this headless stand-in.
      await page.bringToFront()
      await row.getByRole("button", { name: /^Sign in/ }).evaluate((el) => (el as HTMLButtonElement).click())
      await page.waitForURL("**/social/done**")
      check(new URL(page.url()).searchParams.get("as") === "alex@gmail.com", "popup Fill picks the requested chooser account")
    } else {
      // Approach with pointer motion, as a hand does; a synthetic enter after
      // resize is deliberately ignored by the menu's replay guard.
      const row = (await menu.locator("button.row").first().boundingBox())!
      await page.mouse.move(row.x + 40, row.y + row.height / 2, { steps: 4 })
      await page.mouse.move(row.x + 90, row.y + row.height / 2 + 1, { steps: 6 })
      await until("chooser account list expands", async () => await menu.locator("button.row").count() === 3)
      await settled(menu)
      await menu.locator("button.row").filter({ hasText: "alex@gmail.com" }).click()
      await page.waitForURL("**/social/done**")
      check(new URL(page.url()).searchParams.get("as") === "alex@gmail.com", "corner pick selects the exact chooser tile")
    }
    check(!(await hostLog(run)).some((r) => r.type === "fill"), "choosing an existing session discloses no password")
  } catch (err) {
    check(false, `chooser ${mode} threw: ${(err as Error).message.split("\n")[0]}`)
    await diagnose(run, page, `chooser-${mode}`)
  } finally { await close(run) }
}

/** Tells the fake host something through its control file: a push to send, or a status to answer hello with from now on. */
const hostControl = (run: Run, line: Record<string, unknown>) => appendFile(run.control, `${JSON.stringify(line)}\n`)

/**
 * The update a person lives through with a tab open: the extension reloads
 * under a page (its content script orphaned), the daemon goes away and comes
 * back locked, and the helper can't talk to the daemon that's running.
 */
async function lifecycle() {
  const run = await launch({ reloadable: true, unlock: "a newer Deadbolt daemon is running (protocol 9, this is 8)" })
  const page = await run.context.newPage()
  const menus = () => page.frames().filter((f) => f.url().includes("/menu.html"))
  const hosts = () => page.evaluate(() => document.querySelectorAll("[popover=manual]").length)
  const menuText = async () => (await Promise.all(menus().map((f) => f.locator("body").innerText().catch(() => "")))).join("\n")
  /**
   * A click elsewhere first: a menu opens on a field only right after a click
   * on it. Clicked again after a beat while no menu shows: a click that lands
   * before the page's new script has arrived (it's injected a moment after
   * the extension reloads, later on a slow machine) opens nothing.
   */
  const openOn = async (selector: string, what: string, has: string) => {
    let clicked = 0
    return until(what, async () => {
      const f = menus().at(-1)
      if (f && (await f.locator(has).count().catch(() => 0)) > 0) return f
      if (Date.now() - clicked > 2500) {
        await page.click("h1")
        await page.click(selector)
        clicked = Date.now()
      }
      return null
    }, 30_000)
  }
  let cdp: { send: unknown; detach(): Promise<void> } | undefined
  try {
    await page.goto(`${site}/forms/claim`)
    const first = await formsMenu(run, page, "#first", "/forms/claim")
    check(!!first && (await first.locator("button.row", { hasText: "Home" }).count()) === 1, "a claim form's First Name lists the saved addresses")

    // The extension reloads (an update, or off and on) with the tab open and its menu up.
    const old = run.worker
    // Loaded again over CDP, as the Reload button on chrome://extensions does it:
    // chrome.runtime.reload() leaves an extension loaded from the command line off in headless Chromium.
    cdp = await run.context.browser()!.newBrowserCDPSession()
    await (cdp.send as unknown as (method: string, params: unknown) => Promise<unknown>)("Extensions.loadUnpacked", { path: dist })
    const fresh = await until("the reloaded extension's worker", async () => {
      const worker = run.context.serviceWorkers().filter((w) => w !== old && w.url().startsWith(`chrome-extension://${ID}/`)).at(-1)
      return worker && (await worker.evaluate(() => true).catch(() => false)) ? worker : null
    }, 20_000)
    if (!fresh) return
    run.worker = fresh
    await installProbe(fresh)
    check(!!(await until("the orphan's menu goes", async () => menus().length === 0 && (await hosts()) === 0)), "the script the reload cut off takes its menu off the page")
    // No reload of the tab: the new build's script is injected, and the field has its menu again.
    const again = await openOn("#last", "the menu reopens with no tab reload", "button.row")
    check(!!again, "after the extension reloads, a field in the open tab gets its menu with no tab reload")
    if (again) {
      await settled(again)
      check(menus().length === 1 && (await hosts()) === 1, `exactly one menu, from one script (${menus().length} menus, ${await hosts()} hosts)`)
    }

    // The popup lists the addresses and fills, with the page's own menu still up (no Escape first).
    const p = await popup(run, site)
    check((await p.locator(".tab-bar").count()) === 0, "the popup reaches the tab: no Refresh tab bar")
    const home = p.locator(".identity-row").filter({ hasText: "Home" })
    const fill = home.getByRole("button", { name: "Fill Home", exact: true })
    check((await fill.count()) === 1, "the popup lists Addresses with Fill on an address form")
    if (await fill.count()) {
      await page.bringToFront()
      await fill.evaluate((el) => (el as HTMLButtonElement).click())
      await until("the popup's Fill lands", async () => (await page.inputValue("#zip")) === "11201")
      const got = (await values(page, ["first", "last", "a1", "a2", "city", "country", "state", "zip"])).join("|")
      check(got === "Alex|Mercer|123 Main St|Apt 4|Brooklyn|US|NY|11201", `the popup's Fill fills the claim form (${got})`)
    }
    await p.close()

    // The daemon stops (quit, or restarting for an update): nothing is locked, so nothing offers to unlock.
    await hostControl(run, { push: { type: "changed", change: "stopped" } })
    const stopped = await until("the popup says Deadbolt isn't running", async () => {
      const q = await popup(run, site)
      const text = (await q.locator("#app").innerText().catch(() => "")) ?? ""
      await q.close()
      return text.includes("Deadbolt isn't running") ? text : null
    }, 15_000)
    check(!!stopped && !/unlock/i.test(stopped), "a stopped daemon is said as that in the popup, with no Unlock")
    await page.click("h1")
    await page.click("#city")
    await Bun.sleep(1500)
    check(!/Unlock Deadbolt/.test(await menuText()), "and no menu on a field offers to unlock it")

    // A daemon runs again, locked, and it's one this helper can't talk to: the unlock says exactly that.
    await hostControl(run, { status: "locked" })
    await hostControl(run, { push: { type: "changed", change: "started" } })
    await until("the popup says Deadbolt is locked", async () => {
      const q = await popup(run, site)
      const text = (await q.locator("#app").innerText().catch(() => "")) ?? ""
      await q.close()
      return text.includes("Deadbolt is locked")
    }, 15_000)
    const locked = await openOn("#first", "the locked menu offers to unlock", "button.row")
    check(!!locked && /Unlock Deadbolt/.test((await locked.locator("button.row").first().innerText()) ?? ""), "locked, the menu offers Unlock Deadbolt")
    if (locked) {
      await settled(locked)
      // What hello answers once the unlock has failed: the daemon is one this helper can't use.
      await hostControl(run, { status: "unavailable" })
      await Bun.sleep(1000)
      // Picked with the keyboard: headless Chromium on Linux sends a click on
      // a frame added to a page that was open before its script arrived to
      // the page itself, never the menu (see the restored page in bfcache).
      await page.focus("#first")
      await page.keyboard.press("ArrowDown")
      await Bun.sleep(300)
      await page.keyboard.press("Enter")
      const said = await until("the menu says why", async () => {
        const text = await footText(locked)
        return /newer Deadbolt/.test(text) ? text : null
      })
      check(said === "A newer Deadbolt is running than this browser helper. Update Deadbolt, then try again.", `a failed unlock says why, not "pick again" (${said ?? (await footText(locked))})`)
      // The failure asks the host how Deadbolt stands (hello), and the menu follows the answer with its reason still said.
      const settledOn = await until("the menu follows the status the host gives next", async () => (/isn't available/.test(await menuText()) ? await menuText() : null), 10_000)
      check(!!settledOn && !/Unlock Deadbolt/.test(settledOn), "the failed unlock asks how Deadbolt stands: locked becomes unavailable in the open menu, with no unlock offered")
      check(menus().length === 1 && /newer Deadbolt/.test(await footText(locked)), "and the menu stays up to be read while the status settles")
      check((await hostLog(run)).filter((r) => r.type === "unlock-prompt").length === 1, "one unlock was asked of the host")
      const q = await popup(run, site)
      check(/Deadbolt couldn't start/.test((await q.locator("#app").innerText().catch(() => "")) ?? ""), "the popup says the same")
      await q.close()
      // Read, it goes: a menu over a daemon that can't be used holds nothing open (nor an update's reload).
      check(!!(await until("the read menu goes", async () => menus().length === 0 && (await hosts()) === 0, 15_000)), "once read, the menu closes by itself")
    }
  } catch (err) {
    check(false, `lifecycle threw: ${(err as Error).message.split("\n")[0]}`)
    await diagnose(run, page, "lifecycle")
  } finally {
    await cdp?.detach().catch(() => {})
    await close(run)
  }
}
/** A second manager's controls live outside the form, in closed shadow roots. */
async function decoratedLogin() {
  const run = await launch()
  const page = await run.context.newPage()
  const url = "https://www.acme.test/myaccount/login/"
  try {
    await page.route(url, route => route.fulfill({ contentType: "text/html", body: `
      <style>input{display:block;width:360px;height:40px;margin:18px;padding-right:90px}
      label,button{position:absolute}label{left:35px;background:white;font:12px sans-serif}
      .eye{width:24px;height:24px;left:350px;top:92px}</style>
      <form><h1>Sign in</h1>
      <input id=user autocomplete=username><label for=user>Username</label>
      <input id=pw type=password autocomplete=current-password><label for=pw>Password</label>
      <button type=button class=eye aria-label="Show password">◉</button><button>Sign in</button></form>
      <script>
      customElements.define("manager-badge", class extends HTMLElement {
        connectedCallback() {
          this.attachShadow({mode:'closed'}).innerHTML='<button style="width:24px;height:24px">1</button>'
        }
      })
      for(const el of document.querySelectorAll("input")) {
        const box=el.getBoundingClientRect()
        el.nextElementSibling.style.top=box.top-8+"px"
        const badge=document.createElement('manager-badge')
        badge.style.cssText="position:fixed;left:"+(box.right-60)+"px;top:"+(box.top+10)+"px;width:24px;height:24px;z-index:99"
        document.body.append(badge)
        if(el.id==='pw') {
          const eye=document.querySelector(".eye")
          eye.style.left=box.right-28+"px"
          eye.style.top=box.top+10+"px"
        }
        // A controlled input's tracker must see the native write as a change.
        const native=Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,"value")
        let tracked=""
        Object.defineProperty(el,"value",{get:native.get,set(v){tracked=v;native.set.call(this,v)}})
        el.oninput=()=>{if(el.value!==tracked)el.dataset.accepted="yes";tracked=el.value}
        el.onchange=()=>el.dataset.changed="yes"
      }
      </script>` }))
    await page.goto(url)
    const menu = await menuOn(page, "#user")
    if (!menu) return
    check(await menu.locator("#rows").getAttribute("aria-busy") === null, "visible menu advertises readiness after the dwell")
    // Both rows still match. A filter that animates nothing must not
    // invalidate a press on the same visible row.
    await page.keyboard.type("a")
    await page.waitForTimeout(100)
    check(await menu.locator("#rows").getAttribute("aria-busy") === null, "unchanged matches preserve the settled pick")
    await menu.locator("button.row").first().click()
    check(!!await until("controlled login", async () => await page.inputValue("#pw") === "correct horse") &&
      await page.inputValue("#user") === "alex@acme.test" &&
      await page.locator('input[data-accepted=yes][data-changed=yes]').count() === 2,
      "a pick under Username fills both controlled boxes beside shadow badges, floating labels and the eye")
    check(await fillCount(run) === 1, "one settled pick requested one fill")
  } finally { await close(run) }
}

/** Kept id survives a controlled confirmation remount and a same-document submit. */
async function spaReset() {
  const origin = "https://www.acme.test"
  const run = await launch({ saved: origin, offerToSignIn: true })
  const page = await run.context.newPage()
  try {
    const url = origin + "/reset-password"
    await page.route(url, route => route.fulfill({ contentType: "text/html", body: `
      <style>input{display:block;width:320px;height:40px;margin:18px}</style>
      <main><h1>Reset your password</h1><form>
      <input id=new type=password aria-label="New password">
      <input id=confirm type=password aria-label="Repeat password">
      <button type=button>Update password</button></form></main>
      <script>
      document.querySelector("#new").oninput=()=>queueMicrotask(()=>{
        const el=document.querySelector("#confirm")
        el.replaceWith(el.cloneNode())
      })
      document.querySelector("button").onclick=()=>{
        document.querySelector("main").innerHTML="<h1>Password updated!</h1>"
        history.pushState({}, "", "/dashboard")
      }
      </script>` }))
    await page.goto(url)
    const value = await generateIn(run, page)
    if (!value) return
    await until("generation recorded", () => run.worker.evaluate(() => (globalThis as unknown as { __answered: string[] }).__answered.includes("db:generated")))
    await page.click("#new")
    await page.click("#confirm")
    check(await page.inputValue("#new") === value && await page.inputValue("#confirm") === value &&
      !await extensionFrame(page, "menu.html")?.getByRole("option", { name: /^Generate and fill/ }).isVisible(),
      "returning to the generated pair leaves confirmation unobstructed")
    await page.click("button")
    const surface = await saveSurface(page, "SPA save offer", 10000)
    check(!!surface && await badge(run, origin) === "1", "a SPA success banner and pushState lead to a save card")
    check(!(await hostLog(run)).some(r => r.type === "save"), "the SPA never saves on its own")
  } finally { await close(run) }
}

/** WebForms: the whole page is one form; the eye sits over the input's right padding. */
async function resetPassword() {
  const origin = "https://www.acme.test"
  const run = await launch({ saved: origin, offerToSignIn: "default" })
  const page = await run.context.newPage()
  const reset = `${origin}/resetpassword.aspx`
  const login = `${origin}/myaccount/login/`
  const prefix = "ctl00$ctl00$ctl00$ctl00$base_content$web_base_content$home_content$page_content_left$"
  const attrs = (name: string) => `id="${prefix.replaceAll("$", "_")}${name}" name="${prefix}${name}"`
  const field = (name: string) => `<div class="gb-form-field gb-form-field--with-action">
    <input type="password" class="gb-form-control" ${attrs(name)} maxlength="100" autocomplete="">
    <i class="gb-icon gb-icon--password"></i></div>`
  const fixture = `<!doctype html><meta charset="utf-8"><title>Reset Password</title><style>
    .gb-form-field{position:relative;width:652px;margin:16px 0}
    .gb-form-control{display:block;box-sizing:border-box;width:100%;height:38px;padding-right:40px}
    .gb-icon{position:absolute;right:16px;top:50%;transform:translateY(-50%);font:16px/16px sans-serif;width:16px;height:16px}
    .gb-icon::before{content:"◉"} footer{margin-top:1000px}
    </style><form id="aspnetForm" name="aspnetForm" method="post" action="./resetpassword.aspx">
    <header><a href="/login">Sign in</a><div hidden><fieldset><input type=text name=LoginUserName placeholder=Username>
    <div class="gb-form-field gb-form-field--with-action"><input type=password id=gb-signin-password-input name=LoginPassword placeholder=Password></div></fieldset></div></header>
    <main><nav>My Account &gt; Login</nav><h1>Log in to your account → Reset your password</h1>
    <div class="gb-panel__body"><div ${attrs("passwordResetPanel")}>
    <h2>Enter new password</h2><p>All new passwords must contain at least 8 characters. We also suggest having at least one capital and one lower-case letter (Aa-Zz), one special symbol (#, &amp;, % etc), and one number (0-9).</p>
    <div class="gb-mb-2">New Password${field("NewPassword")}(Max 100 characters. Case sensitive)</div>
    <div class="gb-mb-4">Confirm password${field("ConfirmPassword")}</div>
    <div ${attrs("rowButton")}><input type=submit ${attrs("savePassword")} value="Change password"></div>
    </div></div></main>
    <footer id="gbFooter"><fieldset><span id="join-newsletter">Join Our Newsletter &amp; Marketing Communication</span>
    <input type=email name=email placeholder="you@yours.com" aria-labelledby="join-newsletter" data-ncid="input-subscribe"><button>Subscribe</button></fieldset></footer></form>`
  const request = "a".repeat(32)
  const report = async (step: string, args: Record<string, unknown>) => {
    const reports = async () => (await hostLog(run)).filter(r => r.type === "login-report" && r.request === request)
    const n = (await reports()).length
    await hostControl(run, { push: { type: "login", login: { step, request, origin, ...args } } })
    return until(step, async () => (await reports())[n]?.report as { candidates?: { state: string; tab: number; document: string }[]; field?: { maxLength?: number }; state?: string })
  }
  const probe = async () => (await report("password-probe", { conn: 1 }))?.candidates?.[0]
  try {
    // Playwright routes only the first request in a redirect chain. Intercept
    // both documents in Chromium itself so this really is POST -> 303 -> GET.
    const session = await run.context.newCDPSession(page)
    await session.send("Fetch.enable", { patterns: [{ urlPattern: `${origin}/*` }] })
    session.on("Fetch.requestPaused", async ({ requestId, request }) => {
      if (request.method === "POST") {
        await session.send("Fetch.fulfillRequest", { requestId, responseCode: 303, responseHeaders: [{ name: "Location", value: login }] })
        return
      }
      const body = request.url === reset ? fixture :
        `<h1>Sign in</h1><form id=aspnetForm><input autocomplete=username><input type=password autocomplete=current-password><button>Sign in</button></form>`
      await session.send("Fetch.fulfillRequest", {
        requestId, responseCode: 200, body: Buffer.from(body).toString("base64"),
        responseHeaders: [{ name: "Content-Type", value: "text/html; charset=utf-8" }],
      })
    })
    await page.goto(reset)
    await formFound(page)
    const roles = (await verdicts(run, reset)).at(-1)?.roles
    check(roles?.join() === "new-password", "popup sees no username, newsletter or old password (" + roles + ")")
    const p = await popup(run, reset)
    const fill = p.getByRole("button", { name: /^Fill only/ }).first()
    await fill.click()
    await until("toolbar fill finishes", async () => p.isClosed() || await p.locator("#error").isVisible())
    check(!p.isClosed() && (await p.locator("#error").innerText()).includes("needs a new password") &&
      await fillCount(run) === 0, "reset-only popup explains generation before requesting any saved value")
    if (!p.isClosed()) await p.close()
    await page.bringToFront()
    check(await page.evaluate(() => [...document.querySelectorAll<HTMLInputElement>("footer input, main input[type=password]")].every(el => !el.value)), "toolbar Fill leaves the newsletter and reset fields empty")
    const measured = await run.worker.evaluate(async () => {
      const [tab] = await chrome.tabs.query({ active: true })
      const [world] = await chrome.scripting.executeScript({ target: { tabId: tab.id! }, func: async () => {
        const el = document.querySelector("input[id$=NewPassword]")!
        const visible = (n: Element) => new Promise<boolean>(resolve => {
          const io = new IntersectionObserver(([e]) => {
            io.disconnect()
            resolve(e.intersectionRatio === 1 && (e as IntersectionObserverEntry & { isVisible: boolean }).isVisible)
          }, { trackVisibility: true, delay: 100 } as IntersectionObserverInit)
          io.observe(n)
        })
        return { same: self.origin === location.origin, input: await visible(el), wrapper: await visible(el.parentElement!) }
      } })
      return world.result
    })
    check(!!measured?.same && !measured.input && measured.wrapper, "MV3 sees the HTTPS origin; IOv2 marks only the decorated input obscured")
    const eyes = await page.addStyleTag({ content: ".gb-icon{display:none}" })
    check((await probe())?.state === "ready", "the reset pair without eyes passes preflight")
    await eyes.evaluate(el => el.parentNode!.removeChild(el))
    for (const css of [".gb-icon{right:46%}", ".gb-icon::before{position:absolute;right:80px;background:red;width:100px}", ".gb-form-control{opacity:.5}", ".gb-form-control{transform:scale(.85)}",
      ".gb-form-control{clip-path:inset(30%)}", ".gb-form-control{position:fixed;top:-100px}",
      ".gb-form-field::after{content:'';position:absolute;inset:0;opacity:0}", "main::after{content:'';position:absolute;inset:0;pointer-events:none;background:white}"]) {
      const cover = await page.addStyleTag({ content: css })
      check((await probe())?.state === "no_sign_in", `refuse ${css}`)
      await cover.evaluate(el => el.parentNode!.removeChild(el))
    }
    const extra = await page.evaluateHandle(() => {
      const badge = document.createElement("manager-badge")
      badge.attachShadow({ mode: "closed" }).innerHTML = '<button style="height:24px;width:24px">1</button>'
      const r = document.querySelector("input[id$=NewPassword]")!.getBoundingClientRect()
      badge.style.cssText = `position:absolute;z-index:9999;background:white;left:${r.right - 62}px;top:${r.top + 5}px;width:24px;height:24px`
      document.body.append(badge)
      return badge
    })
    check((await probe())?.state === "ready", "a closed-shadow manager badge beside the eye leaves the field visible")
    const original = await extra.evaluate(el => el.style.left)
    await extra.evaluate(el => { el.style.left = "310px" })
    check((await probe())?.state === "no_sign_in", "the same badge over the body blocks agent fill")
    await extra.evaluate((el, left) => { el.style.left = left }, original)
    const candidate = await probe()
    check(candidate?.state === "ready", "the reset pair with both eyes passes agent preflight")
    if (candidate?.state === "ready") {
      const target = { tab: candidate.tab, document: candidate.document }
      const ready = await report("password-prepare", { ...target, username: "alex", create: false })
      check(ready?.field?.maxLength === 100, "prepare rechecks and reports the password rules")
      const filled = await report("password-fill", { ...target, password: "Example-Only-2345" })
      check(filled?.state === "filled" && page.url() === reset && await page.evaluate(() =>
        [...document.querySelectorAll("input:not([type=submit])")].every(n => n instanceof HTMLInputElement &&
          n.value === (n.closest("main") ? "Example-Only-2345" : ""))), "fills just the reset pair and never submits")
      check((await probe())?.state === "no_sign_in", "a second request refuses filled passwords")
      await page.reload()
    }
    // A cover on just the confirmation must not leave a partial fill.
    const openGenerator = async () => {
      await page.click("input[id$=NewPassword]")
      const menu = await until("the inline generator", () => extensionFrame(page, "menu.html"))
      if (!menu) throw new Error("no generator")
      await settled(menu)
      return menu.getByText("Generate and fill")
    }
    const pick = await openGenerator()
    await page.addStyleTag({ content: ".gb-mb-4 .gb-form-field::after{content:'';position:absolute;inset:0;background:white;pointer-events:none}" })
    await pick.click()
    await until("partial approval discarded", async () => (await hostLog(run)).some(r => r.type === "generate-drop"))
    check(await page.evaluate(() => [...document.querySelectorAll<HTMLInputElement>("main input[type=password]")].every(el => !el.value)),
      "a covered confirmation prevents either password write")
    await page.reload()
    let count = 0
    const generate = async () => {
      count++
      await (await openGenerator()).click()
      check(!!await until("keep ack", () => run.worker.evaluate(n => (globalThis as unknown as { __answered: string[] }).__answered.filter(m => m === "db:generated").length === n, count)), "generator kept by host")
      check(await page.evaluate(() => {
        const [a, b] = document.querySelectorAll<HTMLInputElement>("main input[type=password]")
        return !!a.value && a.value === b.value
      }), "inline generator filled both password boxes")
    }
    await generate()
    await page.evaluate(() => document.forms[0].submit())
    await page.waitForURL(login)
    await formFound(page)
    const seen = await run.worker.evaluate(() => (globalThis as unknown as { __seen: string[] }).__seen)
    check(!seen.some(s => s.startsWith("db:capture@")) && seen.includes("db:page@0:/myaccount/login/"), "postback without a submit event lands on a login form")
    const surface = await saveSurface(page, "reset offer", 6000)
    check(!!surface && (await badge(run, origin)) === "1", "login redirect shows both the save surface and toolbar badge")
    if (surface) {
      await settled(surface)
      await surface.locator(".offer-row").hover()
      await until("offer expanded", async () => (await frameBox(surface)).height > 90)
      await settled(surface)
      check(await surface.locator(".offer-title").innerText() === "Update password?" && (await frameBox(surface)).height > 0, "the visible card offers the sole account an update")
      check(!(await hostLog(run)).some(r => r.type === "save"), "nothing saved until the user chooses Update")
      await surface.locator(".offer-row .btn.primary").click()
      const saved = await until("update", async () => (await hostLog(run)).find(r => r.type === "save"))
      const entry = saved?.entry as Record<string, unknown>
      const kept = (await hostLog(run)).find(r => r.type === "generate-keep")
      check(!!saved?.ref && !!entry?.generated && entry.generated === kept?.generated && !("password" in entry), "update names only the kept id")
    }
    await page.goto(reset)
    await generate()
    await page.locator("input[id$=ConfirmPassword]").press("Backspace")
    check(!!await until("edit discards fallback", () => run.worker.evaluate(() =>
      (globalThis as unknown as { __seen: string[] }).__seen.some(s => s.startsWith("db:generated-edited@")))), "editing confirmation cancels the generated fallback")
    await page.evaluate(() => document.forms[0].submit())
    await page.waitForURL(login)
    await formFound(page)
    check(await badge(run, origin) === "", "an edited pair does not offer the abandoned password")
    await page.goto(reset)
    await generate()
    await page.click("input[type=submit]")
    await page.waitForURL(login)
    check(!!await until("ordinary submit offered", async () => (await badge(run, origin)) === "1"), "ordinary reset submit still offers via the toolbar")
    const submitted = await run.worker.evaluate(() => (globalThis as unknown as { __seen: string[] }).__seen)
    check(submitted.filter(s => s.startsWith("db:capture@")).length === 1, "trusted button and submit event capture once")
  } finally { await close(run) }
}

const scenarios: Record<string, (scheme: Scheme) => Promise<void>> = { fillAndTotp, savePrompt, savedInPage, generator, signInWith, locked, notInstalled, formsSurface, a11y, a11yStates }
const once: Record<string, () => Promise<void>> = {
  resetPassword,
  decoratedLogin,
  spaReset,
  chooserSignIn: () => chooserEntry("offer"),
  chooserPopupFill: () => chooserEntry("popup"),
  narrowCornerOffer: () => chooserEntry("narrow"),
  manualSsoSave: () => chooserEntry("manual"),
  film,
  detection,
  coldSave,
  signInShapes,
  signInOutcomes,
  narrowing,
  googleAccount,
  corner,
  signInOffer,
  signInSessions,
  pickSignsIn,
  googleSignIn,
  quietPages,
  signUpStep,
  frameLogins,
  appleWidget,
  icloudLogins,
  frameMoves,
  conditionalHeld,
  rateLimited,
  securityPage,
  keyboardEntry,
  coveredMenu,
  menuScale: async () => {
    for (const scale of [1, 1.25, 1.5, 2.5, 3]) await menuScale(scale)
  },
  menuPosition,
  menuPositionDpr: async () => {
    for (const scale of [1.25, 2]) await menuPosition(scale)
  },
  topLayer,
  viewportResize,
  menuReveal,
  pageZoom,
  pageDismiss,
  escInDialog,
  occlusionSweep,
  midFill,
  coveredPill,
  backForward,
  passkeys,
  browserFill,
  formsShapes,
  formsFrames,
  formsTouchId,
  learnAndNever,
  lifecycle,
}
const gauntletRun = gauntletScenarios<Run>({ site, port: server.port!, launch, close, check, settled, hostLog, isCode, diagnose, popup, video })
Object.assign(once, gauntletRun.scenarios)
const groups: Record<string, string[]> = { gauntlet: Object.keys(gauntletRun.scenarios), forms: ["formsSurface", "formsShapes", "formsFrames", "formsTouchId"], security: ["securityPage", "keyboardEntry", "coveredMenu", "menuScale", "menuPosition", "topLayer", "viewportResize", "occlusionSweep", "midFill", "coveredPill", "backForward"] }
const expand = (flag: string, raw: string) => {
  const parts = raw.split(",")
  if (parts.length === 0 || parts.some((p) => p.length === 0)) {
    throw new Error(`${flag} contains an empty scenario name: ${JSON.stringify(raw)}`)
  }
  return parts.flatMap((name) => groups[name] ?? [name])
}
const picked = only !== undefined ? expand("--only", only) : undefined
const skipped = new Set(skip !== undefined ? expand("--skip", skip) : [])
const unknown = [...(picked ?? []), ...skipped].filter((name) => !(name in scenarios) && !(name in once))
if (unknown.length) throw new Error(`Unknown E2E scenarios: ${unknown.join(", ")}`)

// `--shard <i>/<n>` runs the i-th of n deterministic slices of the units below
// (each scenario in each scheme, then each `once` entry), balanced by these
// run times in seconds (per scheme, CI medians;
// unlisted ones count 10); `--list`
// prints the units and their shards.
const cost: Record<string, number> = {
  detection: 111, occlusionSweep: 54, signInSessions: 47, pickSignsIn: 59, googleSignIn: 41, quietPages: 67, signUpStep: 16, frameLogins: 38, appleWidget: 14, frameMoves: 2, conditionalHeld: 9, savedInPage: 46, securityPage: 183, coveredMenu: 52, generator: 42, signInOutcomes: 39,
  signInShapes: 34, savePrompt: 19, topLayer: 15, keyboardEntry: 14, corner: 12, passkeys: 13, browserFill: 10, rateLimited: 11, signInWith: 7, fillAndTotp: 6, signInOffer: 11,
  coldSave: 7, backForward: 6, narrowing: 5, googleAccount: 7, midFill: 6, coveredPill: 5, viewportResize: 13, locked: 2, notInstalled: 1,
  formsSurface: 42, formsShapes: 47, formsFrames: 28, formsTouchId: 8, learnAndNever: 25, a11y: 15, a11yStates: 3,
  menuReveal: 1, menuScale: 102, menuPosition: 155, menuPositionDpr: 223,
  pageZoom: 9, lifecycle: 18,
  pageDismiss: 5,
  escInDialog: 5,
  ...gauntletRun.cost,
}
const units = [
  ...(["light", "dark"] as const).flatMap((scheme) =>
    Object.entries(scenarios).map(([name, run]) => ({ key: name, name: `${name} (${scheme})`, run: () => run(scheme) })),
  ),
  ...Object.entries(once).map(([name, run]) => ({ key: name, name, run })),
  // The recording runs only when asked for.
].filter((u) => (!picked || picked.includes(u.key)) && !skipped.has(u.key) && (u.key !== "film" || video))
if (!listOnly && units.length === 0) {
  throw new Error("No E2E scenarios matched the given --only/--skip filters")
}
const [part, parts] = (arg("--shard") ?? "1/1").split("/").map(Number)
if (!(parts >= 1 && part >= 1 && part <= parts)) throw new Error("--shard wants <i>/<n> with 1 <= i <= n")
const load = Array<number>(parts).fill(0)
const shardOf = new Map<string, number>()
for (const u of [...units].sort((a, b) => (cost[b.key] ?? 10) - (cost[a.key] ?? 10))) {
  const bin = load.indexOf(Math.min(...load))
  load[bin] += cost[u.key] ?? 10
  shardOf.set(u.name, bin + 1)
}
const mine = units.filter((u) => shardOf.get(u.name) === part)
if (process.argv.includes("--list")) {
  for (const u of units) console.log(`${shardOf.get(u.name)}/${parts}  ${u.name}`)
  server.stop(true)
  process.exit(0)
}
if (parts > 1) console.log(`shard ${part}/${parts}: ${mine.map((u) => u.name).join(", ") || "nothing"}`)

try {
  for (const u of mine) {
    console.log(`\n# ${u.name}`)
    const start = Date.now()
    lastStep = "none yet"
    // A hung scenario fails fast and names where it stopped, instead of
    // holding the job until CI's own timeout.
    const limit = Math.max(180, 4 * (cost[u.key] ?? 10)) * 1000
    let timer: ReturnType<typeof setTimeout> | undefined
    const hung = new Promise<"hung">((done) => { timer = setTimeout(() => done("hung"), limit) })
    const outcome = await Promise.race([u.run().then(() => "done" as const), hung]).finally(() => clearTimeout(timer))
    if (outcome === "hung") {
      console.log(`FAIL ${u.name} hung for ${limit / 1000} s; last step: ${lastStep}`)
      server.stop(true)
      process.exit(1)
    }
    console.log(`  (${u.name}: ${((Date.now() - start) / 1000).toFixed(1)} s)`)
  }
} finally {
  server.stop(true)
}
console.log(failures ? `\n${failures} failed` : "\nall passed")
process.exit(failures ? 1 : 0)
