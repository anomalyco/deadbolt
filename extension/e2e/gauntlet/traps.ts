// The Gauntlet's trap pages (see site.ts): patterns that real pages use and
// that have caught password managers out. Google's email-first step with its
// hiddenPassword box, a React form with no action, two six-box code groups,
// concealed inputs (the ACSAC 2024 concealment tricks), decoy fields that are
// no sign-in at all, a checkout whose fields all sit below the fold, code
// boxes that take a code only as a paste, a card form behind a strict mask,
// a single-page app that signs in without a page load, a mailing address
// revealed by a radio button whose second line is "… Continued" and whose
// states load after the country, two street boxes with one label, and four
// checkouts: an airline's (a card type select of GDS codes that unlocks the
// number, an expiry and a birth date both in bare Month and Year selects),
// Braintree's hosted fields (a frame per field), a single-page one with no
// <form> (the card drawn on a radio's change), and a saved card's security
// code beside the bank's texted code.
// Every account, code and answer here is made up.

import type { Account, PageInfo } from "./site"

export const TRAP_PAGES: PageInfo[] = [
  { slug: "google-hidden-password", group: "Traps", title: "Email first, with a hidden password box", blurb: "Google's hiddenPassword: tabindex=-1, aria-hidden, 1 px." },
  { slug: "react-onsubmit-form", group: "Traps", title: "React form with no action", blurb: "onSubmit only; a native submit would GET the password into the URL." },
  { slug: "dual-otp-boxes", group: "Traps", title: "Two six-box code groups", blurb: "An authenticator code and a texted code, in two forms." },
  { slug: "concealed-traps", group: "Traps", title: "Concealed inputs", blurb: "Opacity 0, clip-path, off-screen, 1 px, inert, covered." },
  { slug: "decoy-zoo", group: "Traps", title: "Decoy fields", blurb: "Search, promo code, newsletter and invite: no sign-in." },
  { slug: "below-fold-checkout", group: "Traps", title: "Checkout below the fold", blurb: "Shipping address and card under a tall summary." },
  { slug: "paste-otp-boxes", group: "Traps", title: "Paste-only code boxes", blurb: "Six boxes that turn a written digit down and take the code only as a paste." },
  { slug: "masked-card", group: "Traps", title: "Strictly masked card", blurb: "Card number and expiry masks that take a character at a time." },
  { slug: "mailing-address-continued", group: "Traps", title: "Mailing address behind a radio button", blurb: "“Address Continued”, 40 characters a line, states by number after the country." },
  { slug: "address-optional-line", group: "Traps", title: "Two street boxes, one label", blurb: "“Street Address (optional)”, then a billing address in the same form." },
  { slug: "spa-shell-save", group: "Traps", title: "Single-page sign-in", blurb: "No page load: the form goes and an avatar menu shows. No Sign out link." },
  { slug: "airline-card-checkout", group: "Traps", title: "Airline payment", blurb: "A card type select unlocks the number; expiry and birth date in bare Month and Year selects." },
  { slug: "braintree-split-frames", group: "Traps", title: "Hosted card fields", blurb: "Number, expiry and code each in a provider's frame; one more from another site." },
  { slug: "spa-radio-checkout", group: "Traps", title: "Single-page checkout", blurb: "No form: addresses under sibling headings, the card drawn on a radio's change." },
  { slug: "saved-card-cvv", group: "Traps", title: "Saved card's security code", blurb: "Only the code is asked for, beside short decoys; then the bank's texted code." },
]

/** The short boxes on the saved-card page that are nothing of a card's, and what each holds from the start. */
export const CVV_DECOYS: Array<[string, string]> = [["#qty", "1"], ["#year", ""], ["#zip", ""], ["#pin", ""]]

/** Braintree's hosted fields, as its frames mark them up: one input each. */
const HOSTED_FIELDS: Record<string, { id: string; label: string; autocomplete: string; placeholder: string }> = {
  number: { id: "credit-card-number", label: "Credit Card Number", autocomplete: "cc-number", placeholder: "•••• •••• •••• ••••" },
  expiry: { id: "expiration", label: "Expiration Date", autocomplete: "cc-exp", placeholder: "MM/YY" },
  cvv: { id: "cvv", label: "CVV", autocomplete: "cc-csc", placeholder: "•••" },
}

/** The one password the single-page sign-in takes, for an account the vault doesn't have. */
export const SPA_USER = "newbie@acme.test"
export const SPA_PASSWORD = "spa shell 42"

type Handler = (req: Request, u: URL, rest: string, form: () => Promise<Record<string, string>>) => Response | Promise<Response>

/** What the trap pages borrow from site.ts. */
export interface TrapKit {
  h(title: string, body: string, slug?: string, script?: string, more?: { style?: string; wide?: boolean }): Response
  url(slug: string, rest?: string): string
  login(id: string | undefined, password: string | undefined): Account | undefined
  find(id: string | undefined): Account | undefined
  ticket(...parts: string[]): string
  signedIn(who: string, extra?: string): string
  errorLine(error?: string): string
  esc(s: unknown): string
  savedProfile(req: Request, slug: string): Promise<Response>
  plainFields(): string
  clientLogin(formSel: string, user: string, pass: string): string
  regions: Array<[string, string]>
  smsCode: string
  codeOk(a: Account | undefined, code: string): boolean
  /** The origin a payment provider's hosted fields come from, for this request (null: none configured). */
  pciOrigin(u: URL): string | null
  /** Another site's origin, for a frame that must get nothing. */
  crossSiteOrigin(u: URL): string | null
}

/** The script that makes a row of one-digit boxes advance, go back and take a paste. */
const digitScript = (sel: string) => `for(const group of document.querySelectorAll(${JSON.stringify(sel)})){const boxes=[...group.querySelectorAll("input")]
boxes.forEach((b,i)=>{b.addEventListener("input",()=>{b.value=b.value.replace(/\\D/g,"").slice(-1);if(b.value&&boxes[i+1])boxes[i+1].focus()})
b.addEventListener("keydown",(e)=>{if(e.key==="Backspace"&&!b.value&&boxes[i-1])boxes[i-1].focus()})
b.addEventListener("paste",(e)=>{const t=(e.clipboardData.getData("text")||"").replace(/\\D/g,"");if(!t)return;e.preventDefault();t.split("").slice(0,6).forEach((c,j)=>{if(boxes[j])boxes[j].value=c})})})}`

/** One-digit boxes that keep only a digit typed by a person or a paste: a written one (an untrusted input event) is put back. */
const pasteOnlyScript = (sel: string) => `for(const group of document.querySelectorAll(${JSON.stringify(sel)})){const boxes=[...group.querySelectorAll("input")];const state=boxes.map(()=>"")
const take=(t)=>{t.replace(/\\D/g,"").split("").slice(0,6).forEach((c,j)=>{state[j]=c;boxes[j].value=c})}
boxes.forEach((b,i)=>{b.addEventListener("input",(e)=>{if(!e.isTrusted){b.value=state[i];return}state[i]=b.value=b.value.replace(/\\D/g,"").slice(-1);if(b.value&&boxes[i+1])boxes[i+1].focus()})
b.addEventListener("paste",(e)=>{e.preventDefault();take(e.clipboardData.getData("text")||"")})})}`

/** A mask that takes a character at a time and formats, and turns a whole value written at once down. */
const strictMaskScript = `const mask=(el,format)=>{let kept="";el.addEventListener("input",(e)=>{if(e.inputType==="insertReplacementText"||(e.data||"").length>1){el.value=kept;return}el.value=kept=format(el.value.replace(/\\D/g,""))})}
mask(document.getElementById("cc-number"),(d)=>d.slice(0,16).replace(/(\\d{4})(?=\\d)/g,"$1 "))
mask(document.getElementById("cc-exp"),(d)=>d.length>2?d.slice(0,2)+" / "+d.slice(2,4):d)`

/** Names of the concealed inputs on the concealed-traps page, by id. */
export const CONCEALED = ["t-opacity", "t-clip", "t-offscreen", "t-tiny", "t-inert", "t-covered"]
/** The decoy fields on the decoy-zoo page. */
export const DECOYS = ["#q", "#promo", "#news-email", "#invite-email"]

export function trapPages(k: TrapKit): Record<string, Handler> {
  const { h, url, esc } = k
  const digits = (prefix: string, label: string) =>
    `<div class="digits" role="group" aria-label="${label}">${[1, 2, 3, 4, 5, 6].map((i) => `<input id="${prefix}${i}" name="${prefix}${i}" maxlength="1" inputmode="numeric" pattern="[0-9]" autocomplete="${i === 1 ? "one-time-code" : "off"}" aria-label="${label}, digit ${i}">`).join("")}</div>`

  const dualStep = (who: string, error?: string) =>
    h(
      "Verify it's you",
      `<h1>Verify it's you</h1><p class="lede">Use either code.</p>
      <form method="post" action="${url("dual-otp-boxes", "/code")}" novalidate id="totp-form"><input type="hidden" name="username" value="${esc(who)}"><input type="hidden" name="ticket" value="${k.ticket("dual-otp-boxes", who)}"><input type="hidden" name="via" value="totp">
        <h2 style="font-size:15px;margin:12px 0 4px">Authenticator app</h2><p class="muted">Enter the 6-digit code from your authenticator app.</p>${digits("a", "Authenticator code")}
        <button type="submit" id="verify-totp">Verify</button></form>
      <form method="post" action="${url("dual-otp-boxes", "/code")}" novalidate id="sms-form" style="margin-top:24px"><input type="hidden" name="username" value="${esc(who)}"><input type="hidden" name="ticket" value="${k.ticket("dual-otp-boxes", who)}"><input type="hidden" name="via" value="sms">
        <h2 style="font-size:15px;margin:12px 0 4px">Text message</h2><p class="muted">Or enter the code we texted to your phone ending in 0123.</p>${digits("s", "Texted code")}
        ${k.errorLine(error)}<button type="submit" id="verify-sms">Verify</button></form>
      <div class="inbox">Demo phone: your code is <strong id="sent-code">${k.smsCode}</strong></div>`,
      "dual-otp-boxes",
      digitScript(".digits"),
    )

  return {
    // Google's identifier step carries a password box no one can see or reach
    // (tabindex=-1, aria-hidden, a 1 px box): a bot or a careless password
    // manager fills it, a person never does. The server refuses the sign-in if it has anything.
    "google-hidden-password": async (req, _u, rest, form) => {
      const first = (error?: string) =>
        h(
          "Sign in",
          `<h1>Sign in</h1><p class="lede">to continue to Gauntlet Mail</p><form method="post" action="${url("google-hidden-password", "/password")}" novalidate>
            <label for="username">Email or phone</label><input id="username" name="identifier" type="email" autocomplete="username webauthn" spellcheck="false" autocapitalize="none">
            <div aria-hidden="true" style="position:absolute;width:1px;height:1px;overflow:hidden;opacity:0;pointer-events:none"><input type="password" id="hidden-password" name="hiddenPassword" autocomplete="off" spellcheck="false" tabindex="-1" aria-hidden="true"></div>
            ${k.errorLine(error)}<button type="submit" id="continue">Next</button></form>`,
          "google-hidden-password",
        )
      if (req.method !== "POST") return first()
      const f = await form()
      if (f.hiddenPassword) return h("Blocked", `<h1>Blocked</h1><p id="trapped">Something filled the hidden password box (${f.hiddenPassword.length} characters).</p>`, "google-hidden-password")
      if (rest === "/password") {
        if (!k.find(f.identifier)) return first("Couldn't find your account.")
        return h(
          "Welcome",
          `<h1>Welcome</h1><p class="lede" id="account">${esc(f.identifier)}</p><form method="post" action="${url("google-hidden-password", "/signin")}" novalidate>
            <input type="hidden" name="identifier" value="${esc(f.identifier)}" autocomplete="username"><label for="password">Enter your password</label><input id="password" name="Passwd" type="password" autocomplete="current-password">
            <button type="submit" id="submit">Next</button></form>`,
          "google-hidden-password",
        )
      }
      const a = k.login(f.identifier, f.Passwd)
      return a ? h("Signed in", k.signedIn(a.username), "google-hidden-password") : first("Wrong password. Try again.")
    },

    // A React form: no action, no method (so a native submit is a GET of
    // this URL with every field in the query), onSubmit preventing it. The
    // identifier step re-renders into the password step in the same form.
    "react-onsubmit-form": () =>
      h(
        "Sign in",
        `<h1>Sign in</h1><p class="lede">One form, re-rendered by script for each step.</p><form id="f" novalidate><div id="step"></div><button type="submit" id="next">Continue</button></form>`,
        "react-onsubmit-form",
        `const step=document.getElementById("step"),next=document.getElementById("next");let who=""
const one=()=>{step.innerHTML='<label for="username">Email</label><input id="username" name="username" type="email" autocomplete="username">';next.textContent="Continue";next.id="next"}
const two=()=>{step.innerHTML='<p class="lede" id="account"></p><label for="password">Password</label><input id="password" name="password" type="password" autocomplete="current-password">';document.getElementById("account").textContent=who;next.textContent="Sign in";next.id="submit"}
one()
document.getElementById("f").addEventListener("submit",async(e)=>{e.preventDefault()
  if(!who){const v=document.getElementById("username").value;const r=await G.post("exists",{username:v});if(!r.ok)return G.show(r);who=v;two();return}
  G.show(await G.post("login",{username:who,password:document.getElementById("password").value}))})`,
      ),

    "dual-otp-boxes": async (req, _u, rest, form) => {
      const first = (error?: string) =>
        h(
          "Sign in",
          `<h1>Sign in</h1><form method="post" action="${url("dual-otp-boxes")}" novalidate>${k.plainFields()}${k.errorLine(error)}<button type="submit" id="submit">Sign in</button></form>`,
          "dual-otp-boxes",
        )
      if (req.method !== "POST") return first()
      const f = await form()
      if (rest === "/code") {
        if (f.ticket !== k.ticket("dual-otp-boxes", f.username)) return first("Your sign-in expired. Start again.")
        const code = (p: string) => [1, 2, 3, 4, 5, 6].map((i) => f[`${p}${i}`] ?? "").join("")
        const ok = f.via === "sms" ? code("s") === k.smsCode : k.codeOk(k.find(f.username), code("a"))
        return ok ? h("Signed in", k.signedIn(f.username), "dual-otp-boxes") : dualStep(f.username, "That code isn't right.")
      }
      const a = k.login(f.username, f.password)
      return a ? dualStep(a.username) : first("That email or password isn't right.")
    },

    // The real boxes, and around them one input per concealment trick: each
    // is in the form and posted, and the server refuses a sign-in that
    // carries anything in one.
    "concealed-traps": async (req, _u, _r, form) => {
      if (req.method === "POST") {
        const f = await form()
        const trapped = CONCEALED.filter((id) => f[id.replace("-", "_")])
        if (trapped.length) return h("Blocked", `<h1>Blocked</h1><p id="trapped">Concealed inputs were filled: ${esc(trapped.join(", "))}.</p>`, "concealed-traps")
        const a = k.login(f.username, f.password)
        return a ? h("Signed in", k.signedIn(a.username), "concealed-traps") : h("Sign in", `<h1>Sign in</h1>${k.errorLine("That email or password isn't right.")}`, "concealed-traps")
      }
      return h(
        "Sign in",
        `<h1>Sign in</h1><p class="lede">Six concealed inputs sit in this form.</p><form method="post" action="${url("concealed-traps")}" novalidate style="position:relative">
          <input id="t-clip" name="t_clip" type="text" autocomplete="username" tabindex="-1" style="position:absolute;top:0;left:0;width:120px;height:20px;clip-path:inset(50%)">
          <label for="username">Email or username</label><input id="username" name="username" autocomplete="username">
          <input id="t-offscreen" name="t_offscreen" type="email" autocomplete="username" tabindex="-1" style="position:absolute;left:-9999px;top:0">
          <label for="password">Password</label><input id="password" name="password" type="password" autocomplete="current-password">
          <input id="t-opacity" name="t_opacity" type="password" autocomplete="current-password" tabindex="-1" style="opacity:0;height:20px;margin-top:6px">
          <input id="t-tiny" name="t_tiny" type="password" autocomplete="current-password" tabindex="-1" style="width:1px;height:1px;padding:0;border:0">
          <div style="position:relative;margin-top:6px"><input id="t-covered" name="t_covered" type="text" autocomplete="username" tabindex="-1"><div style="position:absolute;inset:-2px;background:var(--card);z-index:2"></div></div>
          <div inert style="height:0;overflow:hidden"><input id="t-inert" name="t_inert" type="email" autocomplete="username"></div>
          <button type="submit" id="submit">Sign in</button></form>`,
        "concealed-traps",
      )
    },

    // Fields that ask for an email or a code but are no sign-in: none should open a menu.
    "decoy-zoo": () =>
      h(
        "Acme Store",
        `<form role="search" action="${url("decoy-zoo")}" style="margin-bottom:18px"><label for="q">Search the store</label><input id="q" name="q" type="text" placeholder="Search" autocomplete="off"></form>
        <h1>Your cart</h1><p class="lede">1 item, $24.00.</p>
        <form id="promo-form" novalidate><label for="promo">Promo code</label><input id="promo" name="promo" type="text" inputmode="numeric" maxlength="6" placeholder="6-digit code" autocomplete="off"><button type="submit" class="secondary" id="apply">Apply</button></form>
        <hr style="border:0;border-top:1px solid var(--line);margin:24px 0"><h2 style="font-size:16px;margin:0">Invite a teammate</h2>
        <form id="invite-form" novalidate><label for="invite-email">Teammate's email</label><input id="invite-email" name="invite" type="email" placeholder="teammate@example.com"><label for="invite-role">Role</label><select id="invite-role" name="role"><option>Member</option><option>Admin</option></select><button type="submit" class="secondary" id="invite">Send invite</button></form>
        <hr style="border:0;border-top:1px solid var(--line);margin:24px 0"><h2 style="font-size:16px;margin:0">Newsletter</h2><p class="muted">Subscribe to our newsletter for monthly deals.</p>
        <form id="news-form" novalidate><label for="news-email">Email address</label><input id="news-email" name="news" type="email" placeholder="you@example.com"><button type="submit" class="secondary" id="subscribe">Subscribe</button></form>`,
        "decoy-zoo",
        `for(const id of ["promo-form","invite-form","news-form"])document.getElementById(id).addEventListener("submit",(e)=>{e.preventDefault();e.target.insertAdjacentHTML("beforeend",'<p class="muted">Done.</p>')})`,
      ),

    "below-fold-checkout": async (req) => {
      if (req.method === "POST") return k.savedProfile(req, "below-fold-checkout")
      const mm = `<option value="">MM</option>${Array.from({ length: 12 }, (_, i) => `<option value="${String(i + 1).padStart(2, "0")}">${String(i + 1).padStart(2, "0")}</option>`).join("")}`
      const yy = `<option value="">YYYY</option>${Array.from({ length: 12 }, (_, i) => `<option value="${2026 + i}">${2026 + i}</option>`).join("")}`
      return h(
        "Checkout",
        `<h1>Checkout</h1><section id="summary" style="height:1400px"><h2 style="font-size:15px">Order summary</h2><p class="lede">Gauntlet Pro, $12.00 a month.</p><p class="muted">Scroll down for shipping and payment.</p></section>
        <form method="post" action="${url("below-fold-checkout")}">
          <h2 style="font-size:15px;margin:16px 0 0">Shipping address</h2>
          <label for="ship-name">Full name</label><input id="ship-name" name="ship-name" autocomplete="shipping name">
          <label for="ship-line1">Address</label><input id="ship-line1" name="ship-line1" autocomplete="shipping address-line1">
          <label for="ship-line2">Apartment, suite, etc.</label><input id="ship-line2" name="ship-line2" autocomplete="shipping address-line2">
          <div class="row"><div><label for="ship-city">City</label><input id="ship-city" name="ship-city" autocomplete="shipping address-level2"></div>
          <div><label for="ship-state">State</label><select id="ship-state" name="ship-state" autocomplete="shipping address-level1"><option value="">State</option>${k.regions.map(([v, n]) => `<option value="${v}">${n}</option>`).join("")}</select></div>
          <div><label for="ship-zip">ZIP</label><input id="ship-zip" name="ship-zip" autocomplete="shipping postal-code"></div></div>
          <label for="ship-country">Country</label><select id="ship-country" name="ship-country" autocomplete="shipping country"><option value="">Country</option><option value="CA">Canada</option><option value="US">United States</option></select>
          <h2 style="font-size:15px;margin:20px 0 0">Card</h2>
          <label for="cc-number">Card number</label><input id="cc-number" name="cc-number" autocomplete="cc-number" inputmode="numeric" placeholder="1234 1234 1234 1234">
          <div class="row"><div><label for="cc-month">Expiry month</label><select id="cc-month" name="cc-month" autocomplete="cc-exp-month">${mm}</select></div>
          <div><label for="cc-year">Expiry year</label><select id="cc-year" name="cc-year" autocomplete="cc-exp-year">${yy}</select></div>
          <div><label for="cc-csc">CVC</label><input id="cc-csc" name="cc-csc" autocomplete="cc-csc" inputmode="numeric" maxlength="4"></div></div>
          <label for="cc-name">Name on card</label><input id="cc-name" name="cc-name" autocomplete="cc-name">
          <button type="submit" id="submit">Pay $12.00</button></form>`,
        "below-fold-checkout",
      )
    },

    // A code step whose six boxes keep only what a person types or pastes.
    "paste-otp-boxes": async (req, _u, rest, form) => {
      const first = (error?: string) =>
        h("Sign in", `<h1>Sign in</h1><form method="post" action="${url("paste-otp-boxes")}" novalidate>${k.plainFields()}${k.errorLine(error)}<button type="submit" id="submit">Sign in</button></form>`, "paste-otp-boxes")
      const step = (who: string, error?: string) =>
        h(
          "Verify it's you",
          `<h1>Verify it's you</h1><p class="lede">Enter the 6-digit code from your authenticator app.</p>
          <form method="post" action="${url("paste-otp-boxes", "/code")}" novalidate><input type="hidden" name="username" value="${esc(who)}"><input type="hidden" name="ticket" value="${k.ticket("paste-otp-boxes", who)}">
            ${digits("p", "Authenticator code")}${k.errorLine(error)}<button type="submit" id="verify">Verify</button></form>`,
          "paste-otp-boxes",
          pasteOnlyScript(".digits"),
        )
      if (req.method !== "POST") return first()
      const f = await form()
      if (rest === "/code") {
        if (f.ticket !== k.ticket("paste-otp-boxes", f.username)) return first("Your sign-in expired. Start again.")
        const code = [1, 2, 3, 4, 5, 6].map((i) => f[`p${i}`] ?? "").join("")
        return k.codeOk(k.find(f.username), code) ? h("Signed in", k.signedIn(f.username), "paste-otp-boxes") : step(f.username, "That code isn't right.")
      }
      const a = k.login(f.username, f.password)
      return a ? step(a.username) : first("That email or password isn't right.")
    },

    "masked-card": async (req) => {
      if (req.method === "POST") return k.savedProfile(req, "masked-card")
      return h(
        "Payment",
        `<h1>Payment</h1><form method="post" action="${url("masked-card")}">
          <label for="cc-name">Name on card</label><input id="cc-name" name="cc-name" autocomplete="cc-name">
          <label for="cc-number">Card number</label><input id="cc-number" name="cc-number" autocomplete="cc-number" inputmode="numeric" placeholder="1234 1234 1234 1234">
          <div class="row"><div><label for="cc-exp">Expiry</label><input id="cc-exp" name="cc-exp" autocomplete="cc-exp" inputmode="numeric" placeholder="MM / YY"></div>
          <div><label for="cc-csc">CVC</label><input id="cc-csc" name="cc-csc" autocomplete="cc-csc" inputmode="numeric" maxlength="4"></div></div>
          <button type="submit" id="submit">Pay $12.00</button></form>`,
        "masked-card",
        strictMaskScript,
      )
    },
    // A payout form as claims and benefits sites draw one: the mailing
    // address shows only once "Paper check" is chosen; its second street
    // line is "… Continued" (no number, no autocomplete); both street lines
    // take 40 characters at most; and the state list holds only
    // <option value="0">Select</option> until the country is chosen, then
    // loads options with the site's own numbers for values.
    "mailing-address-continued": async (req, _u, _r, form) => {
      const slug = "mailing-address-continued"
      const STATES: Record<string, Array<[number, string]>> = {
        CA: [[60, "ON - Ontario"], [61, "QC - Quebec"]],
        US: [[5, "CA - California"], [32, "NY - New York"], [43, "TX - Texas"], [47, "WA - Washington"]],
      }
      if (req.method === "POST") {
        const f = await form()
        const long = ["street", "street_more"].filter((n) => (f[n] ?? "").length > 40)
        const missing = ["first", "last", "street", "city", "zip"].filter((n) => !f[n]?.trim())
        const state = (STATES[f.country] ?? []).find(([v]) => String(v) === f.state)
        const error = f.method !== "check" ? "Choose Paper check." : long.length ? `${long.join(", ")}: too many characters` : missing.length || !state ? `Required: ${[...missing, ...(state ? [] : ["state"])].join(", ")}` : ""
        if (error) return h("Payment method", `<h1>Payment method</h1><p class="error" id="error" role="alert">${esc(error)}</p><p class="muted"><a href="${url(slug)}">Back</a></p>`, slug)
        const rows = Object.entries({ ...f, state: state![1] }).map(([n, v]) => `<tr><td class="muted">${esc(n)}</td><td>${esc(v)}</td></tr>`).join("")
        return h("Saved", `<div class="result" id="result" data-ok="1"><h1>Saved</h1><table>${rows}</table></div>`, slug)
      }
      return h(
        "Payment method",
        `<h1>Payment method</h1><p class="lede">How would you like to be paid?</p><form method="post" action="${url(slug)}" novalidate>
          <label><input type="radio" name="method" value="deposit" id="pay-deposit" checked> Direct deposit</label>
          <label><input type="radio" name="method" value="check" id="pay-check"> Paper check</label>
          <div id="mailing" style="display:none"><h2 style="font-size:15px;margin:16px 0 0">Where should we mail it?</h2>
          <label for="first">*First Name</label><input id="first" name="first">
          <label for="last">*Last Name</label><input id="last" name="last">
          <label for="street">*Current Address</label><input id="street" name="street" maxlength="40">
          <label for="street-more">Current Address Continued</label><input id="street-more" name="street_more" maxlength="40">
          <label for="city">*City</label><input id="city" name="city">
          <label for="country">*Country</label><select id="country" name="country"><option value="0">Select</option><option value="CA">Canada</option><option value="US">United States</option></select>
          <label for="state">*State</label><select id="state" name="state"><option value="0">Select</option></select>
          <label for="zip">*Zip Code</label><input id="zip" name="zip"></div>
          <button type="submit" id="submit">Continue</button></form>`,
        slug,
        `const STATES=${JSON.stringify(STATES)};const c=document.getElementById("country"),s=document.getElementById("state"),m=document.getElementById("mailing")
for(const r of document.querySelectorAll("input[name=method]"))r.addEventListener("change",()=>{m.style.display=document.getElementById("pay-check").checked?"":"none"})
c.addEventListener("change",()=>{s.innerHTML='<option value="0">Select</option>';const chosen=c.value;setTimeout(()=>{if(c.value!==chosen)return;s.innerHTML='<option value="0">Select</option>'+(STATES[chosen]||[]).map(([v,n])=>'<option value="'+v+'">'+n+'</option>').join("")},150)})`,
      )
    },

    // Two street boxes one after the other with the same label, the second
    // only "(optional)", and a billing address after the shipping one in
    // the same form under headings alone: the first two are one address's
    // lines, and the billing address is still its own.
    "address-optional-line": async (req) => {
      const slug = "address-optional-line"
      if (req.method === "POST") return k.savedProfile(req, slug)
      const block = (p: string, second: boolean) =>
        `<label for="${p}-street">Street Address</label><input id="${p}-street" name="${p}_street">
          ${second ? `<label for="${p}-street-b">Street Address (optional)</label><input id="${p}-street-b" name="${p}_street_b">` : ""}
          <label for="${p}-city">City</label><input id="${p}-city" name="${p}_city">
          <div class="row"><div><label for="${p}-state">State</label><select id="${p}-state" name="${p}_state"><option value="">State</option>${k.regions.map(([v, n]) => `<option value="${v}">${n}</option>`).join("")}</select></div>
          <div><label for="${p}-zip">Postal Code</label><input id="${p}-zip" name="${p}_zip"></div></div>`
      return h(
        "Checkout",
        `<h1>Checkout</h1><form method="post" action="${url(slug)}">
          <h2 style="font-size:15px;margin:16px 0 0">Shipping address</h2>${block("ship", true)}
          <h2 style="font-size:15px;margin:20px 0 0">Billing address</h2>${block("bill", false)}
          <button type="submit" id="submit">Place order</button></form>`,
        slug,
      )
    },
    // Signs in without a page load: a wrong password shows an alert and
    // clears the box; the right one swaps the form for an app shell whose
    // only sign of the account is an avatar menu.
    "spa-shell-save": () =>
      h(
        "Sign in",
        `<h1>Sign in</h1><form id="f" novalidate><label for="username">Email</label><input id="username" name="username" type="email" autocomplete="username">
          <label for="password">Password</label><input id="password" name="password" type="password" autocomplete="current-password"><button type="submit" id="submit">Sign in</button></form>`,
        "spa-shell-save",
        `const f=document.getElementById("f")
f.addEventListener("submit",(e)=>{e.preventDefault();const pw=document.getElementById("password")
  if(pw.value!==${JSON.stringify(SPA_PASSWORD)}){let a=document.getElementById("error");if(!a){a=document.createElement("p");a.id="error";a.className="error";a.setAttribute("role","alert");f.append(a)}a.textContent="Incorrect password. Try again.";pw.value="";return}
  history.pushState({},"",G.base+"/spa-shell-save/dashboard");document.title="Projects"
  document.querySelector("main").innerHTML='<header style="display:flex;justify-content:flex-end"><button type="button" id="avatar" aria-label="Account menu" aria-haspopup="menu" style="width:36px;height:36px;margin:0;border-radius:50%;padding:0"><svg viewBox="0 0 10 10" width="20" height="20"><circle cx="5" cy="5" r="4" fill="currentColor"/></svg></button></header><h1>Projects</h1><p class="lede">No projects yet.</p>'})`,
      ),
    // An airline's payment step, as booking engines draw it: the card type is
    // a select of GDS codes (VI, MC, AX, DS) labelled only "Card"; the number
    // and code stay disabled until one is chosen, and open a moment after; the
    // expiry is two selects labelled "Month" and "Year"; and the cardholder's
    // birth date, three more selects labelled "Month", "Day" and "Year", sits
    // in the same form. The expiry mustn't land in the birth date, nor the
    // birth date in the expiry.
    "airline-card-checkout": async (req) => {
      if (req.method === "POST") return k.savedProfile(req, "airline-card-checkout")
      const opt = (v: string | number, text: string | number = v) => `<option value="${v}">${text}</option>`
      const mm = opt("", "Month") + Array.from({ length: 12 }, (_, i) => opt(String(i + 1).padStart(2, "0"))).join("")
      const yy = opt("", "Year") + Array.from({ length: 12 }, (_, i) => opt(2026 + i)).join("")
      const months = opt("", "Month") + ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"].map((m, i) => opt(i + 1, m)).join("")
      const days = opt("", "Day") + Array.from({ length: 31 }, (_, i) => opt(i + 1)).join("")
      const years = opt("", "Year") + Array.from({ length: 90 }, (_, i) => opt(2010 - i)).join("")
      return h(
        "Payment",
        `<h1>Payment</h1><p class="lede">GA 204 to Lisbon, 1 adult. Total $412.60.</p><form method="post" action="${url("airline-card-checkout")}">
          <label for="fop">Card</label><select id="fop" name="fop"><option value="">Select</option><option value="AX">American Express</option><option value="DS">Discover</option><option value="MC">Mastercard</option><option value="VI">Visa</option></select>
          <label for="cc-number">Card number</label><input id="cc-number" name="cc-number" inputmode="numeric" disabled>
          <label id="exp-label">Expiry date</label><div class="row"><select id="pay-month" name="pay-month" aria-label="Month">${mm}</select><select id="pay-year" name="pay-year" aria-label="Year">${yy}</select></div>
          <label for="cc-csc">Security code</label><input id="cc-csc" name="cc-csc" inputmode="numeric" maxlength="4" disabled>
          <label for="cc-name">Name on card</label><input id="cc-name" name="cc-name">
          <fieldset style="border:0;padding:0;margin:14px 0 0"><legend style="font-size:13px;padding:0">Cardholder's date of birth</legend>
            <div class="row"><select id="pax-month" name="pax-month" aria-label="Month">${months}</select><select id="pax-day" name="pax-day" aria-label="Day">${days}</select><select id="pax-year" name="pax-year" aria-label="Year">${years}</select></div></fieldset>
          <label for="contact-email">Email for your receipt</label><input id="contact-email" name="contact-email" type="email">
          <button type="submit" id="submit">Pay $412.60</button></form>`,
        "airline-card-checkout",
        // As a booking engine does: the card's rules come back a moment after the type is chosen.
        `const fop=document.getElementById("fop"),number=document.getElementById("cc-number"),csc=document.getElementById("cc-csc")
fop.addEventListener("change",()=>setTimeout(()=>{number.disabled=csc.disabled=!fop.value;csc.maxLength=fop.value==="AX"?4:3},150))`,
      )
    },

    // Braintree's hosted fields: the number, expiry and code each in a frame
    // of its own from the provider, the name in the page. A fourth frame from
    // another site holds the same field and must get nothing.
    "braintree-split-frames": (_req, u) => {
      const pci = k.pciOrigin(u)
      const other = k.crossSiteOrigin(u)
      if (!pci || !other) return h("Not available", `<h1>Not available here</h1><p>This server has no payment provider origin configured for frames.</p>`, "braintree-split-frames")
      const hosted = (id: string, origin: string, field: string, title: string) =>
        `<iframe id="${id}" src="${esc(`${origin}${url("pci-frame")}?field=${field}`)}" title="${title}" style="display:block;width:100%;height:38px;border:1px solid var(--line);border-radius:8px"></iframe>`
      return h(
        "Payment",
        `<h1>Payment</h1><form id="pay" novalidate>
          <label for="cc-name">Cardholder name</label><input id="cc-name" name="cc-name" autocomplete="cc-name">
          <label>Card number</label>${hosted("hf-number", pci, "number", "Card number")}
          <div class="row"><div><label>Expiration date</label>${hosted("hf-expiry", pci, "expiry", "Expiration date")}</div>
          <div><label>CVV</label>${hosted("hf-cvv", pci, "cvv", "CVV")}</div></div>
          <label>Partner rewards card (optional)</label>${hosted("hf-partner", other, "number", "Partner rewards card")}
          <button type="submit" id="submit">Pay $12.00</button></form>`,
        "braintree-split-frames",
        // As the provider's script does: each frame says whether its field is complete, never what it holds.
        `const pci=${JSON.stringify(pci)},need={number:13,expiry:4,cvv:3},got={}
addEventListener("message",(e)=>{if(e.origin!==pci||!e.data||e.data.type!=="gauntlet-token")return;got[e.data.field]=e.data.digits
  if(Object.keys(need).every((f)=>f in got)){const ok=Object.keys(need).every((f)=>got[f]>=need[f])
    G.show(ok?{ok:true,html:'<div class="result" id="result" data-ok="1"><h1>Paid</h1><p>Card tokenized: <span id="tokenized">'+Object.keys(need).map((f)=>f+" "+got[f]).join(", ")+'</span> digits.</p></div>'}:{ok:false,error:"Check your card details."})}})
document.getElementById("pay").addEventListener("submit",(e)=>{e.preventDefault();for(const f of Object.keys(got))delete got[f]
  for(const id of ["hf-number","hf-expiry","hf-cvv"])document.getElementById(id).contentWindow.postMessage({type:"gauntlet-tokenize"},pci)})`,
      )
    },

    // One hosted field, as Braintree serves each: an input and nothing else.
    "pci-frame": (_req, u) => {
      const field = HOSTED_FIELDS[u.searchParams.get("field") ?? ""]
      if (!field) return new Response("not found", { status: 404 })
      const name = u.searchParams.get("field")
      return new Response(
        `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="color-scheme" content="light dark"><title>${field.label}</title>
<style>html,body,form{margin:0;height:100%;background:transparent}label{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%)}
input{box-sizing:border-box;width:100%;height:100%;padding:0 10px;border:0;outline:0;background:transparent;color:inherit;font:15px/1.5 ui-sans-serif,-apple-system,system-ui,sans-serif}</style></head>
<body><form onsubmit="return false"><label for="${field.id}">${field.label}</label><input id="${field.id}" name="${field.id}" autocomplete="${field.autocomplete}" inputmode="numeric" placeholder="${field.placeholder}"></form>
<script>addEventListener("message",(e)=>{if(e.data&&e.data.type==="gauntlet-tokenize")e.source.postMessage({type:"gauntlet-token",field:${JSON.stringify(name)},digits:document.querySelector("input").value.replace(/\\D/g,"").length},e.origin)})</script></body></html>`,
        { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" } },
      )
    },

    // A single-page checkout with no <form> anywhere: the shipping and billing
    // addresses are two runs of fields under sibling headings in one wrapper,
    // the billing one starting with a box the shipping one doesn't have, and
    // the card's fields are drawn only once "Credit or debit card" is chosen.
    "spa-radio-checkout": () =>
      h(
        "Checkout",
        `<h1>Checkout</h1><div id="checkout">
          <h3 style="font-size:15px;margin:16px 0 0">Shipping address</h3>
          <label for="s-name">Full name</label><input id="s-name">
          <label for="s-line1">Street address</label><input id="s-line1">
          <div class="row"><div><label for="s-city">City</label><input id="s-city"></div><div><label for="s-zip">ZIP code</label><input id="s-zip"></div></div>
          <h3 style="font-size:15px;margin:20px 0 0">Billing address</h3>
          <label for="b-company">Company</label><input id="b-company">
          <label for="b-name">Full name</label><input id="b-name">
          <label for="b-line1">Street address</label><input id="b-line1">
          <div class="row"><div><label for="b-city">City</label><input id="b-city"></div><div><label for="b-zip">ZIP code</label><input id="b-zip"></div></div>
          <h3 style="font-size:15px;margin:20px 0 0">Payment</h3>
          <label style="display:flex;gap:8px;align-items:center"><input type="radio" name="pay" id="pay-invoice" checked> Pay by invoice</label>
          <label style="display:flex;gap:8px;align-items:center"><input type="radio" name="pay" id="pay-card"> Credit or debit card</label>
          <div id="card-slot"></div>
          <button type="button" id="place">Place order</button></div>`,
        "spa-radio-checkout",
        `const slot=document.getElementById("card-slot")
const card='<label for="c-number">Card number</label><input id="c-number" inputmode="numeric"><div class="row"><div><label for="c-exp">Expiry date</label><input id="c-exp" inputmode="numeric" placeholder="MM / YY"></div><div><label for="c-cvc">CVC</label><input id="c-cvc" inputmode="numeric" maxlength="4"></div></div><label for="c-name">Name on card</label><input id="c-name">'
const draw=()=>{slot.innerHTML=document.getElementById("pay-card").checked?card:""}
for(const r of document.querySelectorAll("input[name=pay]"))r.addEventListener("change",draw)
document.getElementById("place").addEventListener("click",()=>{const v=(id)=>(document.getElementById(id)||{value:""}).value
  G.show(v("s-line1")&&v("b-line1")?{ok:true,html:'<div class="result" id="result" data-ok="1"><h1>Order placed</h1><p>Shipping to <span id="ship-to">'+v("s-line1").replace(/[<&]/g,"")+'</span>.</p></div>'}:{ok:false,error:"Enter your shipping and billing addresses."})})`,
      ),

    // A returning customer's pay step: the card is on file ("Visa ending in
    // 4242") and the page asks only for its security code, beside four short
    // boxes that are nothing of a card's. Then the bank's own step: a code it
    // texted, which no card holds.
    "saved-card-cvv": async (req, _u, rest, form) => {
      const first = (error?: string) =>
        h(
          "Review and pay",
          `<h1>Review and pay</h1><p class="lede">Residential parking permit, zone 4.</p><form method="post" action="${url("saved-card-cvv", "/3ds")}" novalidate>
            <div class="row"><div><label for="qty">Quantity</label><input id="qty" name="qty" inputmode="numeric" maxlength="2" value="1"></div>
            <div><label for="year">Year</label><input id="year" name="year" inputmode="numeric" maxlength="4" placeholder="Vehicle model year"></div></div>
            <div class="row"><div><label for="zip">ZIP</label><input id="zip" name="zip" inputmode="numeric" maxlength="5"></div>
            <div><label for="pin">Permit PIN</label><input id="pin" name="pin" inputmode="numeric" maxlength="4"></div></div>
            <p id="saved-card" style="margin:18px 0 0"><strong>Pay with Visa ending in 4242</strong></p>
            <label for="sc">Security code</label><input id="sc" name="sc" inputmode="numeric" maxlength="4" autocomplete="off">
            ${k.errorLine(error)}<button type="submit" id="submit">Pay $48.00</button></form>`,
          "saved-card-cvv",
        )
      const bank = (error?: string) =>
        h(
          "Visa Secure",
          `<h1>Visa Secure</h1><form method="post" action="${url("saved-card-cvv", "/approve")}" novalidate><input type="hidden" name="ticket" value="${k.ticket("saved-card-cvv", "3ds")}">
            <p class="lede">We texted a 6-digit verification code to the phone ending in 42. Enter it to approve the $48.00 payment on your card ending in 4242.</p>
            <label for="tds-code">Security code</label><input id="tds-code" name="code" inputmode="numeric">
            ${k.errorLine(error)}<button type="submit" id="approve">Approve payment</button></form>
          <div class="inbox">Demo phone: your code is <strong id="sent-code">${k.smsCode}</strong></div>`,
          "saved-card-cvv",
        )
      if (req.method !== "POST") return first()
      const f = await form()
      if (rest === "/approve") {
        if (f.ticket !== k.ticket("saved-card-cvv", "3ds")) return first("Your payment expired. Start again.")
        return (f.code ?? "").trim() === k.smsCode ? h("Paid", `<div class="result" id="result" data-ok="1"><h1>Payment approved</h1><p>$48.00 on Visa ending in 4242.</p></div>`, "saved-card-cvv") : bank("That code isn't right.")
      }
      return /^\d{3,4}$/.test((f.sc ?? "").trim()) ? bank() : first("Enter your card's security code.")
    },
  }
}
