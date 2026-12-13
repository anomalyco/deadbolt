import type { DiagReason } from "./protocol"
import { failure } from "./bg/diag"
import { reportDiagnostic, watchErrors } from "./diagnostics"
import { emailTileId, chooserHit } from "./content/chooser"
import { isAccountPage, isChooserPage, isSignInPage, pageAccountOf, providerForPage } from "./signin"
// Content script, in every frame of http(s) pages: finds login forms, opens
// the inline menu on their fields, applies fills, and hands what the user
// submitted to the background so it can offer to save it. Scheduling and
// submit tracking are ported from Foyer (github.com/R44VC0RP/foyer,
// src/content.ts, by Ryan Vogel), without its sign-in recording.

import { asksNewPassword, controlText, isVisible, ownerOf, providerForControl, scanPage, type Field } from "./content/detect"
import { SIGNIN_SETTING, signInOn } from "./auth-state"
import { authReport, SIGN_OUT, signInSignal, takeSignInAction } from "./content/auth-state"
import { initFrameChecks } from "./content/embed"
import { scanForms, type FormField } from "./content/forms"
import { formRegion, scanGraph, type FormGraph } from "./content/graph"
import { applySiteRecipes, buildSiteRecipe, RecipeAsks, recipeSubmit } from "./content/recipe"
import { readSubmitted } from "./content/formfill"
import { manualFields, withManual } from "./content/manual"
import { fillable, ownValue, rendered, trackUserInput } from "./content/fill"
import { alreadySaved, passwordStep } from "./content/password"
import { generatedId } from "./content/generate"
import { closeMenu, initMenu, markSubmitted, menuHost, noteSubmitGesture, ownPill, refreshMenu, send, stepped } from "./content/inline"
import { matchesFilledForm } from "./content/inline/fill"
import { arrive, arrivedLate, atEnd, ended, scoped } from "./content/lifetime"
import { initLearn, learnScanned } from "./content/learn"
import { agentFacts, formFailed, noteSubmitShell, pageFacts } from "./content/outcome"
import { initPasskeyChannel } from "./content/passkeys"
import { chainActive, initProviderChain } from "./content/provider-chain"
import { deepActiveElement, eventTarget, openRoots } from "./content/shadow"
import { settleDue, settleStep, type Settle } from "./content/settled"
import { noteStop, readyPlan, settledPlan, submitPlan, type SubmitPlan, type SubmitStep } from "./content/signin-submit"
import { tapEcho } from "./content/sweep"
import { IDENTIFIER_ROLES, type SurfaceKind, type ToContent } from "./messages"
import { paymentProvider } from "./payments"

const isTop = window === window.top
let offerSignIn = false
/** The top page follows "Offer to sign in" (see the start of this script, at the end of the file). */
function followSignInSetting() {
  void chrome.storage.local.get(SIGNIN_SETTING).then((s) => { offerSignIn = signInOn(s[SIGNIN_SETTING]); if (offerSignIn) scheduleScan() })
  chrome.storage.onChanged.addListener((changes, area) => {
    if (area === "local" && SIGNIN_SETTING in changes) { offerSignIn = signInOn(changes[SIGNIN_SETTING].newValue); signalSent = ""; retriedSignal = ""; scheduleScan() }
  })
}
const SCAN_INTERVAL_MS = 750
/** How soon an unchanged sign-in signal is sent again when the background couldn't decide on it. */
const RETRY_SIGNAL_MS = 5000
const QUIET_AFTER_MS = 2500
/** A submitted form still showing this long after means the sign-in failed. */
const FAILED_AFTER_MS = 5000

/** Live fields of the current login form. Never sent anywhere. */
let fields: Field[] = []
/** Fields the user asked to fill where the scan found no login (see content/manual.ts), until they go or the page moves on. */
let manual: Field[] = []
let submitControl: Element | undefined
let kind: SurfaceKind | null = null
/** The page shows a sign-in-provider button. */
let provider = false
/** Bumped whenever the set of fields changes, so a fill can't land on a different form. */
let formId = 0
/** Live identity and payment fields (see content/forms.ts), and their snapshot, as for logins. */
let formFields: FormField[] = []
let formsId = 0
let formsReported = ""
let lastSignature = ""
/** Whether the background was last told of a form here, so it hears when it goes. */
let reported = false
let lastUrl = location.href
let quietTimer: number | undefined
/** The URL (and step) the background was last told settled for, and the login form then, so it's told once a sign-in. */
let settledFor: Settle | null = null
let reportedChipAccount = ""
let afterSubmitTimer: number | undefined
let lastSubmitAt = 0
/** This document's submits so far: a failure names the one it's about. */
let submission = 0
let failureTimer: number | undefined
/** A site may submit itself when the last digit fills. Suppress only our duplicate click. */
let submittedForm: HTMLFormElement | undefined
/** When identity or card fields were last submitted here, and this document's count of such submits. */
let formsSubmitAt = 0
let formsSubmission = 0
/**
 * The top page: a payment provider's frame below has card fields (the
 * background says so, see db:forms-frames), so a submit here may carry a
 * card typed there, even with no identity or card field of the page's own.
 */
let cardFrames = false
/** The forms taught on this origin (content/recipe.ts), as the host lists them, and the page they were asked for. */
let recipes: string[] = []
const recipeAsks = new RecipeAsks()
/** The last scan's graph: a taught recipe locates its fields in it. */
let graph: FormGraph | undefined
/** How long a submitted identity or card form is watched for going away or being turned down. */
const FORM_WATCH_MS = 60_000

const sameFields = (a: Field[], b: Field[]) =>
  a.length === b.length && a.every((f, i) => f.el === b[i].el && f.role === b[i].role && f.owner.form === b[i].owner.form && f.owner.parent === b[i].owner.parent)

/** Finds the login form's fields now. */
function refresh() {
  if (!document.body) return
  // One walk of the page's shadow roots serves the whole scan: nothing in it
  // runs page script. A discovery walk: fills are checked on a full one.
  const roots = openRoots(document, undefined, true)
  scannedRoots = roots
  watchShadowRoots(roots)
  // One read of every control's box, style and label, shared by both scans below.
  graph = scanGraph(roots)
  const result = scanPage(graph)
  kind = result.kind
  provider = result.provider
  // A form the scan passed over that the user taught Deadbolt (content/recipe.ts) is a login form here.
  let scanned = kind && kind !== "reset" ? result.fields : []
  let submit = result.submit
  // One whose form changed shape since (stale) gives nothing: the scan decides alone.
  if (!kind && recipes.length) {
    const learned = applySiteRecipes(graph, location.origin, location.pathname, recipes)
    if (learned.fields.length && learned.cluster) {
      scanned = learned.fields.map((f) => ({ el: f.el, role: f.role, owner: ownerOf(f.el) }))
      kind = learned.fields.some((f) => f.role === "new-password") ? "signup" : "login"
      // Only its own form's button: never one the scan found elsewhere on the page.
      submit = recipeSubmit(learned.cluster)
    }
  }
  // A reset form's email box isn't something to fill. Fields the user asked
  // to fill by hand stand in for it until they go back to it (see withManual);
  // they're no kind of form the background may sign in with.
  const taken = withManual(scanned, manual, deepActiveElement())
  manual = taken.manual
  const next = taken.fields
  if (manual.length) kind = null
  if (!sameFields(fields, next)) formId++
  fields = next
  // A reset form's box submits nothing Deadbolt fills: no button of ours.
  submitControl = kind && kind !== "reset" ? submit : undefined
  // A field a login form claims (its email box) is the login's.
  const forms = scanForms(graph).filter((f) => !fields.some((l) => l.el === f.el))
  const same = forms.length === formFields.length && forms.every((f, i) => f.el === formFields[i].el && f.role === formFields[i].role && f.section === formFields[i].section && f.form === formFields[i].form && f.parent === formFields[i].parent)
  if (!same) formsId++
  formFields = forms
}

/** The shadow roots the last scan walked (see refresh). */
let scannedRoots: Array<Document | ShadowRoot> = [document]
/** The sign-in signal the background last heard of here, and when it may hear the same one again (it asked to). */
let signalSent = ""
let signalRetryAt = Infinity
let retriedSignal = ""
let retryTimer: ReturnType<typeof setTimeout> | undefined

/**
 * Asks the background about a corner offer and a provider chain's next step
 * only when the page shows something of a sign-in (see signInSignal), and
 * only when that changes: a busy page that shows none keeps the service
 * worker asleep. A chain serving this document is asked each scan. A
 * transient busy "retry" schedules at most one timer retry per signal; locked
 * and disconnected tabs wake via db:signin-retry push instead.
 */
function askAboutSignIn() {
  if (!isTop || !offerSignIn || document.hidden || !document.body) return
  const chain = chainActive()
  if (chain) void send({ type: "db:provider-check" })
  const signal = signInSignal(state, provider, scannedRoots)
  if (!signal) {
    signalSent = ""
    retriedSignal = ""
    return
  }
  if (signal === signalSent && Date.now() < signalRetryAt) return
  if (signal !== signalSent) retriedSignal = ""
  signalSent = signal
  signalRetryAt = Infinity
  void send<string>({ type: "db:signin-check", signal, ...(provider ? { provider: true } : {}) }).then((reply) => {
    if (reply === "retry" && signalSent === signal) {
      signalRetryAt = Date.now() + RETRY_SIGNAL_MS
      if (retriedSignal !== signal) {
        retriedSignal = signal
        clearTimeout(retryTimer)
        retryTimer = setTimeout(askAboutSignIn, RETRY_SIGNAL_MS)
      }
    }
  })
  if (!chain) void send({ type: "db:provider-check" })
}

/**
 * Asks the background once per page for the forms taught on this origin,
 * only where the scan found no login form but the page has fields: a page
 * with none, or with a form the scan took, keeps the service worker asleep.
 */
function askRecipes() {
  const page = location.origin + location.pathname
  if (kind || manual.length || !graph?.controls.length || !recipeAsks.due(page)) return
  recipeAsks.asking(page)
  void send<string[] | null>({ type: "db:recipes-ask" }).then((reply) => {
    if (!Array.isArray(reply)) return recipeAsks.failed()
    recipes = reply.filter((r): r is string => typeof r === "string")
    if (recipes.length) scheduleScan()
  })
}

/** Tells the background which kinds of form this frame has, when that changes (card fills span frames). */
function reportForms() {
  const kinds = [...new Set(formFields.map((f) => f.kind))].sort()
  const signature = JSON.stringify([location.href, kinds, formsId])
  if (signature === formsReported || (!kinds.length && !formsReported)) return
  formsReported = kinds.length ? signature : ""
  void send({ type: "db:forms-page", kinds, form: formsId })
}

function scan() {
  if (ended() || document.hidden || !document.body) return
  if (location.href !== lastUrl) {
    lastUrl = location.href
    lastSignature = ""
    manual = []
    // A single-page app back on a page asks for its taught forms again (one may be new since).
    recipeAsks.navigated()
  }
  refresh()
  askRecipes()
  void report(false)
  reportForms()
  learnScanned()
  if (offerSignIn && isTop) askAboutSignIn()

  // On a verified provider sign-in step (Google/Apple/Microsoft), report a
  // visible account chip once per document so passkey/2FA/cookie flows can
  // link the exact provider account without needing a password submit.
  if (isAccountPage(location.href)) {
    const p = providerForPage(location.href)
    if (p && isSignInPage(p, location.href)) {
      const chip = [...document.querySelectorAll("[data-profile-identifier]")].find((c) => c.getClientRects().length > 0)
      const acct = pageAccountOf(chip?.textContent?.slice(0, 501))
      if (acct && acct !== reportedChipAccount) {
        reportedChipAccount = acct
        void send({ type: "db:sso-account", account: acct, chooser: false })
      }
    }
  }

  // Autofocused login fields get the menu once the form is recognised.
  const active = deepActiveElement()
  if (active instanceof HTMLInputElement && fields.some((f) => f.el === active)) refreshMenu(active)

  // The top page showing no login form for a moment, or a code step, is
  // where a sign-in may have finished or moved on. The background then asks
  // what the page shows (db:probe) and decides whether to offer a save.
  if (!isTop) return
  window.clearTimeout(quietTimer)
  // Once a sign-in, and a sign-in is its login form as much as its URL: an
  // app that signs out and opens its Sign in modal over `/` settles again
  // for the form it shows now (see content/settled.ts).
  if (kind === "mfa") {
    const step = settleStep(true, location.href)
    if (settleDue(settledFor, step, formId)) {
      settledFor = { step, form: formId }
      send({ type: "db:settled" })
    }
  } else if (!kind) {
    const url = location.href
    quietTimer = window.setTimeout(() => {
      if (kind || location.href !== url) return
      const step = settleStep(false, url)
      if (!settleDue(settledFor, step, formId)) return
      settledFor = { step, form: formId }
      send({ type: "db:settled" })
    }, QUIET_AFTER_MS)
  }
}

/**
 * A moment after a submit in the top page, whatever it shows: an error or
 * the form back with its password emptied tells the background the sign-in
 * failed, and a page that kept its form settles a retry.
 */
function settleAfterSubmit() {
  if (!isTop || !kind || kind === "reset") return
  window.clearTimeout(afterSubmitTimer)
  const url = location.href
  afterSubmitTimer = window.setTimeout(() => {
    if (location.href === url && kind) send({ type: "db:settled" })
  }, QUIET_AFTER_MS)
}

/**
 * Tells the background about the login form when it changes, and once when
 * it goes away; with `always`, now whatever it was told before. Resolves once
 * the background has it.
 */
async function report(always: boolean) {
  const roles = [...new Set(fields.map((f) => f.role))].sort()
  const moved = stepped()
  // An empty username box says nothing of its value, only that it's empty
  // (a "Use a different account" step ends a sign-in session).
  const identifier = fields.find((f) => IDENTIFIER_ROLES.includes(f.role))
  const idEmpty = !!identifier && !identifier.el.value
  // Which of them are drawn AND currently fillable without running the costly paint walk:
  // a sliding/fading password step (e.g. Google v3) may read rendered() before landing on-screen/on-top.
  const shown = fields.map((f) => rendered(f.el))
  const ready = fields.map((f, i) => shown[i] && fillable(f.el, ownPill(), false, false, false))
  // A password box that says it wants a new password (autocomplete), whatever
  // the detector made of the form: a sign-in session doesn't fill it (see Autofill.page).
  const asksNew = asksNewPassword(fields)
  const signature = JSON.stringify([location.href, kind, roles, formId, moved, idEmpty, shown, ready, asksNew])
  const tell = always || (kind ? signature !== lastSignature : reported)
  lastSignature = kind ? signature : ""
  reported = !!kind
  if (tell) await send({ type: "db:page", kind, roles, form: formId, stepped: moved, idEmpty, asksNew })
}

/** The background's messages to this frame's page scan (the menu, the frame checks and the rest hear their own). */
const onMessage = (message: ToContent, _sender: chrome.runtime.MessageSender, respond: (reply?: unknown) => void): true | void => {
  if ((message?.type === "db:fill" && message.automatic) || message?.type === "db:provider-act") submittedForm = undefined
  if (message?.type === "db:password") {
    if (!isTop || !offerSignIn) return void respond("sign_in_off")
    let reason: DiagReason = "page_changed"
    void passwordStep(message, code => { reason = code }).then(
      result => respond(result || reason),
      err => respond(failure(err)),
    )
    return true
  }
  if (message?.type === "db:auth-probe") {
    if (!isTop || !offerSignIn) return void respond(null)
    return void respond(authReport(state, message.fresh === true, message.agent === true))
  }
  if (message?.type === "db:signin-retry") {
    clearTimeout(retryTimer)
    signalRetryAt = 0
    askAboutSignIn()
    return void respond(true)
  }
  if (message?.type === "db:signin-go") {
    const action = isTop && offerSignIn ? takeSignInAction(message.action, state, message.account) : null
    respond(action ? action.kind : false)
    // Answer before a navigation unloads the asking document.
    if (action) setTimeout(() => {
      if (action.kind === "form") void report(true)
      else {
        if (action.kind === "tile") markSubmitted(true)
        action.element.click()
      }
    }, 0)
    return
  }
  if (message?.type === "db:signin-submit") {
    void sessionSubmit(message).then(respond, () => respond(false))
    return true
  }
  if (message?.type === "db:recipes-set") {
    recipes = Array.isArray(message.recipes) ? message.recipes.filter((r): r is string => typeof r === "string") : []
    recipeAsks.asking(location.origin + location.pathname)
    const before = fields
    refresh()
    // The fields a forgotten form gave are no login form now: a menu open on one of them goes.
    if (!sameFields(before, fields)) closeMenu()
    void report(false)
    return void respond(true)
  }
  if (message?.type === "db:forms-frames") {
    if (isTop) cardFrames = message.on === true
    return
  }
  // The background asks a frame below what it holds, right after the user's
  // own submit in the top page (see bg/save.ts): never the top page itself.
  if (message?.type === "db:forms-read") {
    if (isTop || !formFields.length) return void respond(null)
    void readSubmitted(formFields, menuHost()).then(respond, () => respond(null))
    return true
  }
  if (message?.type === "db:sso-check") {
    if (!isTop) return void respond(false)
    settledFor = null
    window.clearTimeout(quietTimer)
    scheduleScan()
    return void respond(true)
  }
  if (message?.type === "db:probe") {
    let sandboxed = self.origin === "null"
    if (!sandboxed && !isTop) {
      try { sandboxed = window.frameElement?.hasAttribute("sandbox") === true } catch {}
    }
    if (sandboxed || (!isTop && (message.agent !== true || innerWidth <= 0 || innerHeight <= 0))) return void respond(null)
    try {
      refresh()
      const effectiveKind = kind ?? (manual.length ? "login" : null)
      const username = typeof message.username === "string" ? message.username : undefined
      respond(
        message.agent === true
          ? agentFacts(effectiveKind, fields, username, provider, isTop && message.shell === true)
          : pageFacts(effectiveKind, fields, username, provider, message.shell === true),
      )
    } catch {
      respond(null)
    }
    return
  }
  if (message?.type !== "db:report") return
  if (!recipes.length) recipeAsks.navigated()
  refresh()
  askRecipes()
  report(true).then(() => respond(true), () => respond(false))
  return true
}

// ---- Scheduling -------------------------------------------------------------

let scheduled = false
let lastScanAt = 0
let scanTimer: number | undefined
function scheduleScan() {
  if (scheduled || ended()) return
  scheduled = true
  const wait = Math.max(0, SCAN_INTERVAL_MS - (Date.now() - lastScanAt))
  scanTimer = window.setTimeout(() => {
    scheduled = false
    lastScanAt = Date.now()
    scan()
  }, wait)
}

const OBSERVE: MutationObserverInit = {
  childList: true,
  subtree: true,
  attributes: true,
  attributeFilter: ["type", "class", "hidden", "autocomplete", "aria-hidden", "inert", "style", "disabled", "readonly"],
}
let observer: MutationObserver | null = null

function start() {
  scheduleScan()
  observer = new MutationObserver(scheduleScan)
  observer.observe(document.documentElement, OBSERVE)
  // SPA navigations that don't touch the DOM much.
  const moves = window.setInterval(() => {
    if (location.href !== lastUrl) scheduleScan()
  }, 1000)
  // A script whose extension has gone watches nothing and waits on nothing (content/lifetime.ts).
  // The scan already on its way too: it would watch new shadow roots again.
  atEnd(() => {
    observer?.disconnect()
    observer = null
    window.clearTimeout(scanTimer)
    window.clearInterval(moves)
    for (const timer of [quietTimer, afterSubmitTimer, failureTimer]) window.clearTimeout(timer)
    clearTimeout(retryTimer)
  })
  window.addEventListener("pagehide", () => clearTimeout(retryTimer), scoped())
  document.addEventListener("visibilitychange", scheduleScan, scoped())
  // A frame can be scanned before the page above has given it its size: its
  // fields aren't drawn yet, and nothing in it changes when they are.
  window.addEventListener("resize", scheduleScan, scoped())
  // A box that slides open (Apple's password box) is drawn in full only once
  // its transition ends, which no mutation says: scan again then.
  const moved = (e: Event) => {
    if (e.target instanceof HTMLInputElement || (e.target instanceof Element && e.target.querySelector("input"))) scheduleScan()
  }
  document.addEventListener("transitionend", moved, scoped(true))
  document.addEventListener("animationend", moved, scoped(true))
  // Back from the back/forward cache: the background forgot this document's form.
  window.addEventListener("pageshow", (event) => {
    if (!event.persisted) return
    lastSignature = ""
    formsReported = ""
    signalSent = ""
    retriedSignal = ""
    scheduleScan()
  }, scoped())
}

// Shadow roots need their own observer, and their own submit listener:
// "submit" doesn't cross shadow boundaries the way click and keydown do.
const watchedRoots = new WeakSet<ShadowRoot>()
function watchShadowRoots(roots: Array<Document | ShadowRoot>) {
  for (const root of roots) {
    if (!(root instanceof ShadowRoot) || watchedRoots.has(root)) continue
    watchedRoots.add(root)
    observer?.observe(root, OBSERVE)
    root.addEventListener("submit", onSubmit, scoped(true))
  }
}

// ---- Submits ------------------------------------------------------------------

/**
 * The only place the extension reads what was typed: right as the user
 * submits a login form. The background keeps it in memory for a few minutes
 * to offer a save once the sign-in goes through, and drops it after.
 */
function submitted() {
  const now = Date.now()
  if (now - lastSubmitAt < 800 || !fields.length) return
  lastSubmitAt = now
  const matches = (f: Field, role: Field["role"] | Field["role"][]) => (Array.isArray(role) ? role.includes(f.role) : f.role === role)
  // Usernames are often filled in by the site itself; passwords count only
  // if they're what was last typed or filled (see ownValue). Values are read
  // and checked synchronously: a postback may destroy this document.
  const username = fields.find((f) => matches(f, IDENTIFIER_ROLES) && f.el.value)?.el.value
  const read = (role: Field["role"]) => {
    const f = fields.find((x) => matches(x, role) && x.el.value)
    return f ? ownValue(f.el, f.el.value) : undefined
  }
  // Sign-up and change-password forms: the new password (first box; the
  // confirmation must match it or the site rejects the form anyway).
  const password = read("password")
  const newPassword = read("new-password")
  if (newPassword && fields.some(f => f.role === "new-password" && f.el.value !== newPassword)) return
  if (alreadySaved(newPassword ?? password)) return
  // A username alone still counts: email-first sign-ins submit it a step
  // before the password, and no check runs without one.
  if (!username && !password && !newPassword) return
  const roles = [...new Set(fields.map((f) => f.role))]
  // A generated password stays with the daemon: name it instead (including when filled into a lone password box).
  const generatedNew = generatedId(newPassword)
  const generatedPw = generatedId(password)
  const generated = generatedNew ?? generatedPw
  const sameAsNew = !!newPassword && password === newPassword
  const effectiveKind = kind ?? (manual.length ? "login" : null)
  const attempt = ++submission
  // This submit's sign-in is its own: whatever the page settles as next is
  // news, even on a URL a sign-in here settled for already.
  settledFor = null
  send({ type: "db:capture", username, password: generatedPw || sameAsNew ? undefined : password, newPassword: generatedNew ? undefined : newPassword, generated, title: document.title, kind: effectiveKind, roles, submission: attempt })
  watchForFailure(effectiveKind, roles, attempt)
}

/**
 * Five seconds after a submit, the same kind of form on the same page with a
 * password or code box showing means the site turned it down (1Password's
 * check): the background then offers nothing. A newer submit takes over: the
 * form showing still after a retry says nothing about the retry.
 */
function watchForFailure(submittedKind: SurfaceKind | null, roles: Field["role"][], attempt: number) {
  window.clearTimeout(failureTimer)
  const secret: Field["role"][] = roles.filter((r) => r === "password" || r === "new-password" || r === "otp")
  if (!submittedKind || !secret.length) return
  const page = location.origin + location.pathname
  failureTimer = window.setTimeout(() => {
    if (location.origin + location.pathname !== page || attempt !== submission) return
    refresh()
    const effectiveKind = kind ?? (manual.length ? "login" : null)
    if (effectiveKind === submittedKind && fields.some((f) => secret.includes(f.role) && isVisible(f.el))) send({ type: "db:failed", submission: attempt })
  }, FAILED_AFTER_MS)
}

// ---- Identity and card submits ------------------------------------------------

/** Where a form sends what it holds: the submitter's formaction, the form's action, else this page. */
function sameOriginAction(form: HTMLFormElement, submitter?: Element | null): boolean {
  try {
    const action = new URL(submitter?.getAttribute("formaction") ?? form.getAttribute("action") ?? location.href, document.baseURI)
    // A javascript: action stays in the page, which sends what it likes itself.
    return !/^https?:$/.test(action.protocol) || action.origin === location.origin
  } catch {
    return false
  }
}

/**
 * The user themselves submitted identity or card fields (of `form`, or the
 * page's when there's none): what they typed goes to the background, which
 * keeps it in memory and offers to save it once the submit has gone through
 * (bg/save.ts). Costs nothing on a page without such fields. A form posting
 * to another origin is left alone, except in a payment provider's own frame.
 */
function formsSubmitted(form: HTMLFormElement | null, submitter?: Element | null) {
  if (!formFields.length && !(isTop && cardFrames)) return
  const now = Date.now()
  if (now - formsSubmitAt < 800) return
  if (form && !sameOriginAction(form, submitter) && !paymentProvider(new URL(location.href))) return
  const fields = form ? formFields.filter((f) => f.form === form) : formFields
  if (!fields.length && !(isTop && cardFrames)) return
  formsSubmitAt = now
  void readSubmitted(fields, menuHost()).then((got) => {
    // The top page asks the provider's frames below even with nothing of its own.
    if (!got.card && !got.identity && !(isTop && cardFrames)) return
    const attempt = ++formsSubmission
    send({ type: "db:form-capture", ...got, submission: attempt })
    watchFormOutcome(attempt, fields, form)
  })
}

/**
 * After a submit of identity or card fields: their going away (the page
 * moved on in place) says it went through, and still showing five seconds
 * on with an error (a declined card, a required field) says it didn't. A
 * newer submit takes over. A page that loads a new document is judged by
 * the background instead.
 */
function watchFormOutcome(attempt: number, fields: FormField[], form: HTMLFormElement | null) {
  const els = fields.map((f) => f.el)
  if (!els.length) return
  const started = Date.now()
  const look = () => {
    if (ended() || attempt !== formsSubmission || document.hidden) return
    if (!els.some((el) => el.isConnected && rendered(el))) return void send({ type: "db:form-outcome", submission: attempt, ok: true })
    if (Date.now() - started >= FAILED_AFTER_MS && formFailed(els, form)) return void send({ type: "db:form-outcome", submission: attempt, ok: false })
    if (Date.now() - started < FORM_WATCH_MS) window.setTimeout(look, QUIET_AFTER_MS)
  }
  window.setTimeout(look, QUIET_AFTER_MS)
}

/** A button that says it pays, orders or goes on: a checkout's own, often outside any form. */
const GOES_ON = /^(pay|pay now|pay \S+|place (your )?order|order now|buy|buy now|purchase|complete (order|purchase|payment|checkout)|check ?out|continue|next|save|save (address|card|details)|submit|confirm|subscribe|donate|add card|update|review order|proceed)\b/i
/** The longest label such a button has; a longer one isn't read. */
const GOES_ON_MAX = 40

/**
 * A click that submits identity or card fields: on a real button (a
 * `<button>` or an `input` of type submit or button, never an element that
 * only says it's a button), in the form that holds the fields, or for fields
 * in no form, beside them (under the same few parents). A form's submit
 * control counts whatever it says; any other button only if it says it pays
 * or goes on. Returns the fields' form, or undefined when the click isn't one.
 */
function formsSubmitClick(target: Element | null): { form: HTMLFormElement | null; control: Element } | undefined {
  const control = target?.closest?.('button, input[type="submit"], input[type="button"]')
  if (!(control instanceof HTMLButtonElement || control instanceof HTMLInputElement)) return undefined
  const form = control.form
  const holds = form ? formFields.some((f) => f.form === form) || (isTop && cardFrames && !!form.querySelector("iframe")) : besideFields(control)
  if (!holds) return undefined
  if (form && control.matches(SUBMITS)) return { form, control }
  // The label's length first, so a big control's whole text is never read.
  const label = control instanceof HTMLInputElement ? control.value : (control.getAttribute("aria-label") ?? (control.childElementCount <= 4 && (control.textContent?.length ?? 0) <= GOES_ON_MAX * 2 ? control.textContent : "") ?? "")
  const trimmed = label.trim()
  return trimmed.length <= GOES_ON_MAX && GOES_ON.test(trimmed) ? { form, control } : undefined
}

/** A button outside any form, next to identity or card fields outside one (or the top page's provider frame). */
function besideFields(control: Element): boolean {
  let node = control.parentElement
  for (let depth = 0; node && depth < 4; depth++, node = node.parentElement) {
    if (formFields.some((f) => !f.form && node!.contains(f.el)) || (isTop && cardFrames && node.querySelector("iframe"))) return true
  }
  return false
}

const realTarget = (event: Event) => eventTarget(event)

// Only the user's own clicks and keypresses count: pages can dispatch
// synthetic ones. Two things hang off a submit, with two different bars:
//
// - Saving (captured): a trusted click on the submit control, Enter in a
//   field, or a trusted submit event. That filters out pages that drive
//   their own forms; it doesn't prove the user chose the values, and nothing
//   relies on it doing so: a capture only ever leads to an offer the user
//   has to accept, after the outcome judge (bg/save.ts).
// - A sign-in session's next step (stepped, db:submitted): only the user's
//   own click on a submit control or Enter in a field, or a submit event
//   right after one. A page's form.requestSubmit() fires a submit event the
//   browser marks trusted, so a submit event alone doesn't count here.
const GESTURE_WINDOW_MS = 1000
let submitGestureAt = -Infinity

/** What was submitted goes to the background, to offer to save it if the sign-in works. */
function captured() {
  noteSubmitShell()
  scheduleScan()
  submitted()
  settleAfterSubmit()
}

/** The user themselves submitted: a sign-in session may move on to its next step. */
function stepSubmitted() {
  markSubmitted()
  void send({ type: "db:submitted" })
}

/** The step (formId) an automatic session last submitted here: each is submitted once. */
let sessionSubmitted = -1
let sessionSubmittedAsk = -1
let sessionSubmitting = -1

/**
 * An automatic session's submit of the step it just filled (see
 * content/signin-submit.ts), checked now and again after a short settle.
 * The guarded extension pick explicitly authorized it; other
 * script-generated submits still can't advance a session.
 */
async function sessionSubmit(message: Extract<ToContent, { type: "db:signin-submit" }>): Promise<boolean> {
  if (sessionSubmitting === message.form || sessionSubmittedAsk === message.form) return false
  const currentStep = (): SubmitStep | null => {
    refresh()
    const matched = formId === message.form || matchesFilledForm(message.form, fields)
    if (!offerSignIn || document.hidden || !matched || sessionSubmitted === formId || sessionSubmittedAsk === message.form) return null
    return { kind, fields, submit: submitControl, first: message.first === true, account: message.account, ours: ownPill() }
  }
  const verifyResolved = (p: SubmitPlan) => formId === message.form || matchesFilledForm(message.form, fields, p.form)
  const plan = (): SubmitPlan | null => {
    const s = currentStep()
    if (!s) return null
    const p = submitPlan(s)
    if (typeof p === "string") {
      console.info(`Deadbolt: sign-in submit skipped (${p})`)
      return null
    }
    return verifyResolved(p) ? p : null
  }
  sessionSubmitting = message.form
  try {
    const first = await readyPlan(currentStep)
    if (!first || typeof first === "string") {
      if (typeof first === "string") console.info(`Deadbolt: sign-in submit skipped (${first})`)
      return false
    }
    if (!verifyResolved(first)) return false
    // The page submitted the form itself as the last value went in: that's the step's submit.
    if (first.form && submittedForm === first.form) {
      sessionSubmitted = formId
      sessionSubmittedAsk = message.form
      stepSubmitted()
      tapEcho(first.button)
      return true
    }
    // Esc during the settle, or the step changing, stops it (see settledPlan).
    const after = await settledPlan(first, plan)
    if (!after) return false
    sessionSubmitted = formId
    sessionSubmittedAsk = message.form
    captured()
    stepSubmitted()
    if (!after.form || submittedForm !== after.form) after.button.click()
    tapEcho(after.button)
    return true
  } finally {
    if (sessionSubmitting === message.form) sessionSubmitting = -1
  }
}

/** The user's own click on a submit control or Enter in a field. */
function gesture() {
  submitGestureAt = performance.now()
  noteSubmitGesture()
}

// SPA buttons and WebForms link buttons often post without a submit
// event. Only a trusted click in the password cluster counts.
const SAVES_PASSWORD = /^(?:reset|set|change|update|save|create)(?: (?:my|your|new))? password\b|^save(?: changes)?$|^create account$|^sign up$/i
const SUBMITS = 'button:not([type]), button[type="submit"], input[type="submit"], input[type="image"]'

function passwordButton(node: Element) {
  if (!node.matches("button, input[type=button], [role=button], a[href]") || !SAVES_PASSWORD.test(controlText(node))) return false
  return fields.some(({ el, owner, role }) => {
    if (role !== "new-password") return false
    if (!owner.form) return el.closest("dialog, [role=dialog], main, section")?.contains(node)
    return owner.form === node.closest("form") && formRegion(el, owner.form) === formRegion(node, owner.form)
  })
}

function onClick(event: MouseEvent) {
  if (!event.isTrusted) return
  let node = realTarget(event) as Element | null
  const p = isTop && providerForPage(location.href)
  if (p && isChooserPage(p, location.href) && isSignInPage(p, location.href)) {
    const tile = node?.closest('[data-identifier], [data-email], [data-test-id*="@"]')
    const account = tile && emailTileId(tile)
    if (tile && account && chooserHit(tile)) void send({ type: "db:sso-account", account })
  }
  if (formFields.length || (isTop && cardFrames)) {
    const click = formsSubmitClick(node)
    if (click) formsSubmitted(click.form, click.control)
  }
  const control = node?.closest("a, button, [role=button]")
  if (isTop && control instanceof HTMLElement && isVisible(control) && !control.matches(":disabled, [aria-disabled=true]")) {
    const label = controlText(control)
    if (!SIGN_OUT.test((control.getAttribute("aria-label") || control.textContent || "").trim())) {
      const chosen = providerForControl(control, label)
      if (chosen) void send({ type: "db:sso-intent", provider: chosen })
    }
  }
  if (offerSignIn && isTop && control instanceof HTMLElement && control.matches("a, button") && isVisible(control) &&
      !control.matches(":disabled, [aria-disabled=true]") && SIGN_OUT.test((control.getAttribute("aria-label") || control.textContent || "").trim())) {
    const box = control.getBoundingClientRect()
    const hit = event.detail === 0 ? deepActiveElement() === control :
      event.clientX >= box.left && event.clientX <= box.right && event.clientY >= box.top && event.clientY <= box.bottom &&
      control.contains(document.elementFromPoint(event.clientX, event.clientY))
    if (box.width > 0 && box.width <= 320 && box.height > 0 && box.height <= 96 &&
        box.top >= 0 && box.left >= 0 && box.bottom <= innerHeight && box.right <= innerWidth && hit)
      void send({ type: "db:signin-signout" })
  }
  for (let depth = 0; node instanceof Element && depth < 6; depth++, node = node.parentElement) {
    if (submitControl && node === submitControl) {
      gesture()
      captured()
      return stepSubmitted()
    }
    if (passwordButton(node)) return captured()
    // A secondary submitter may post via form.submit(), with no submit
    // event. Capture it too, but don't advance a session on this alone.
    if ((node instanceof HTMLInputElement || node instanceof HTMLButtonElement) && node.matches(SUBMITS) &&
        node.form && submitsFields(node.form, node)) {
      gesture()
      return captured()
    }
  }
}

function submitsFields(form: HTMLFormElement, submitter: HTMLElement | null) {
  return fields.some(f => f.owner.form === form && (!submitter || formRegion(f.el, form) === formRegion(submitter, form)))
}

function onSubmit(event: Event) {
  if (!event.isTrusted) return
  const form = realTarget(event)
  if (form instanceof HTMLFormElement) formsSubmitted(form, (event as SubmitEvent).submitter)
  if (!(form instanceof HTMLFormElement) || !submitsFields(form, (event as SubmitEvent).submitter)) return
  submittedForm = form
  captured()
  if (performance.now() - submitGestureAt <= GESTURE_WINDOW_MS) stepSubmitted()
}

function onKeydown(event: KeyboardEvent) {
  if (event.isTrusted && event.key === "Escape") noteStop()
  if (event.isTrusted && event.key === "Escape" && (isTop || fields.length > 0) && offerSignIn) void send({ type: "db:signin-stop" })
  if (!event.isTrusted || event.key !== "Enter") return
  const target = realTarget(event)
  const own = formFields.find((f) => f.el === target && !(f.el instanceof HTMLTextAreaElement))
  if (own) formsSubmitted(own.el.form ?? own.form)
  if (!fields.some((f) => f.el === target)) return
  gesture()
  captured()
  stepSubmitted()
}

/** The user asked to fill `el` (see content/manual.ts): whether it's a login field now. */
function adopt(el: HTMLInputElement): boolean {
  refresh()
  if (fields.some((f) => f.el === el)) return true
  manual = manualFields(el)
  refresh()
  if (!fields.some((f) => f.el === el)) return false
  teach()
  return true
}

/**
 * The fields the user just asked to fill by hand, as a recipe (see
 * content/recipe.ts): the background keeps it on the login a pick fills
 * them with, so the next visit finds this form without asking.
 */
function teach() {
  teachable = false
  // Only a top page is taught (bg/recipes.ts).
  if (!isTop) return
  const cluster = manual[0] && graph?.clusterOf(manual[0].el)
  if (!cluster || !manual.every((f) => graph?.clusterOf(f.el) === cluster)) return
  const recipe = buildSiteRecipe(location.origin, location.pathname, cluster, manual)
  if (!recipe) return
  teachable = true
  void send({ type: "db:recipe-learn", recipe, form: formId })
}
/** The fields the user asked to fill by hand made a recipe (see teach), which a pick on them keeps. */
let teachable = false

const state = { targets: () => fields, form: () => formId, kind: () => kind, rescan: refresh, formFields: () => formFields, formsForm: () => formsId, manual: adopt, teaching: () => teachable && manual.length > 0 && fields === manual }

// One script a document. A second copy in a page that has a live one (the
// background injecting into tabs open before it started, bg/reinject.ts)
// does nothing; an orphan of an earlier build has retired by now, or does
// the moment it's told (content/lifetime.ts).
if (arrive()) {
  watchErrors("content.js", (reason, line) => reportDiagnostic({ type: "db:diag", event: "content_error", reason, line }), scoped())
  // First, while it's still document_start: the hook is waiting for its
  // port. Never for a script injected after the page's own ran: the page
  // could take the port (content/passkeys.ts), so its passkeys stay the
  // browser's until it reloads.
  if (!arrivedLate()) initPasskeyChannel(send)
  followSignInSetting()
  chrome.runtime.onMessage.addListener(onMessage)
  initMenu(state)
  let unreadyKey = ""
  let unreadyTries = 0
  let unreadyTimer: ReturnType<typeof setTimeout> | undefined
  atEnd(() => clearTimeout(unreadyTimer))
  window.addEventListener("pagehide", () => clearTimeout(unreadyTimer), scoped())
  window.addEventListener("pageshow", (event) => { if (event.persisted) { unreadyKey = ""; unreadyTries = 0 } }, scoped())
  initFrameChecks(state, () => {
    // Re-report once a sliding/fading step finishes transitioning into view (bounded per form).
    const key = `${location.href}#${formId}`
    if (key !== unreadyKey) {
      unreadyKey = key
      unreadyTries = 0
    }
    if (unreadyTries >= 8) return
    unreadyTries++
    lastSignature = ""
    clearTimeout(unreadyTimer)
    unreadyTimer = setTimeout(() => {
      if (!ended()) scheduleScan()
    }, 250)
  })
  // A provider sign-in chain's submit: what db:signin-submit does after its checks.
  initProviderChain(state, {
    enabled: () => isTop && offerSignIn,
    submit(form, button) {
      captured()
      stepSubmitted()
      if (!form || submittedForm !== form) button.click()
      tapEcho(button)
    },
    submitControl: () => submitControl,
  })
  initLearn()
  // On window, in the capture phase, from document_start: these run before any
  // listener a page script can add, so a page can't swap a value in first.
  window.addEventListener("input", trackUserInput, scoped(true))
  window.addEventListener("click", onClick, scoped(true))
  window.addEventListener("submit", onSubmit, scoped(true))
  window.addEventListener("keydown", onKeydown, scoped(true))
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start, { once: true, signal: scoped().signal })
  else start()
}
