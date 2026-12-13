// Service worker: the extension's only link to its vault, which is its own
// (bg/local.ts: crates/ext-core in an offscreen document's worker). It
// answers the content scripts, the inline menu, the popup and the vault page.
//
// An e2e build for the fake-host suite (scripts/build.ts --e2e) and a
// native-host build (--native) talk to a native host instead (bg/host.ts):
// DEADBOLT_NATIVE is false in every other build, and that code drops out.

import { watchErrors } from "./diagnostics"
import { diag, diagnostics, failure } from "./bg/diag"
import { AgentLogins } from "./bg/agent"
import { Autofill } from "./bg/autofill"
import { listenFillDoors } from "./bg/doors"
import { Forms } from "./bg/forms"
import { fromExtensionPage, topTarget } from "./bg/frames"
import { HostError } from "./bg/backend"
import { Host } from "./bg/host"
import { AutoLocker, readAutoLock, writeAutoLock } from "./bg/auto-lock"
import { LocalVault, VAULT_PAGE } from "./bg/local"
import { Learner } from "./bg/learn"
import { TopPages } from "./bg/pages"
import { Passkeys } from "./bg/passkeys"
import { Recipes } from "./bg/recipes"
import { reinjectOnce, unreachableTab } from "./bg/reinject"
import { Reloader } from "./bg/reload"
import { reconcile, unlockFailure } from "./bg/unlock"
import { ManualSso } from "./bg/sso"
import { Saver } from "./bg/save"
import { SignInWith } from "./bg/signinwith"
import { senderOrigin } from "./bg/site"
import { ProviderChain } from "./bg/provider-chain"
import { SiteIcons } from "./bg/site-icons"
import { UniversalSignIn } from "./bg/universal"
import { ownVault, type PopupForms, type PopupReply, type Status, type StatusChanged, type ToBackground } from "./messages"
import { providerOrigins } from "./signin"

// A build-time constant (scripts/build.ts; test/setup.ts sets it for tests):
// false in every build but the fake-host e2e and --native ones, where the branches that
// reach bg/host.ts are kept. Anywhere else they, and bg/host.ts, drop out of
// the bundle.
declare const DEADBOLT_NATIVE: boolean
const host: Host | LocalVault = DEADBOLT_NATIVE ? new Host() : new LocalVault()
if (DEADBOLT_NATIVE) diagnostics.post = notice => (host as Host).postDiagnostic(notice)
Object.assign(globalThis, { deadboltDiagnostics: () => diagnostics.recent() })
watchErrors("background.js", (reason, line) => diag("bg_error", "bg", reason, undefined, { line }))
const autoLock = host instanceof LocalVault ? new AutoLocker(() => host.lock()) : undefined
if (host instanceof LocalVault && autoLock) {
  host.used = () => autoLock.used()
  host.listen()
  autoLock.listen()
}
const saver = new Saver(host)
// A recording's REC stays on the toolbar button over an offer's or a prompt's "1".
const passkeys = new Passkeys(host, { keepBadge: (tabId) => saver.pending(tabId) !== undefined, badge: (tabId, text) => learner.badge(tabId, text) })
const signInWith = new SignInWith(host)
const providers = new ProviderChain(host, passkeys, signInWith)
const autofill = new Autofill(host, passkeys, (tabId, site) => saver.username(tabId, site), signInWith, providers)
const recipes = new Recipes(host, (origin, fresh) => autofill.list(origin, fresh), (origin) => autofill.forgetList(origin))
autofill.taught = (target, ref, form) => void recipes.filled(target, ref, form)
autofill.mayTeach = (target) => recipes.allowed(target)
const learner = new Learner(host, { badgeUnder: (tabId) => (saver.pending(tabId) || passkeys.prompt(tabId) ? "1" : "") })
saver.badge = (tabId, text) => learner.badge(tabId, text)
learner.listen()
const forms = new Forms(host)
const siteIcons = new SiteIcons(host)
const sso = new ManualSso(host, providers, saver)
autofill.notedGenerated = (target, source, id) => saver.noteGenerated(target, source, id)
autofill.notedFill = (target, account) => void sso.notedFill(target, account)
const universal = new UniversalSignIn(host, autofill, (tabId) => saver.occupiesCorner(tabId) || autofill.menuOpen(tabId), providers)
autofill.signedOut = (target, framed, agent) => universal.signedOutNow(target, framed, agent)
autofill.framedReported = (tabId) => void universal.recheck(tabId)
saver.dismissSignIn = autofill.dismissOffer = (tabId) => universal.dismissOffer(tabId)
autofill.onMenuClosed = (tabId) => universal.menuClosed(tabId)
autofill.onListInvalidated = (origin) => universal.forgetList(origin)
// An app's own navigation (history.pushState) is a new page without a
// document load: the corner offer and the capture belong to the one before it.
const pages = new TopPages({
  offer: (tabId, url) => void universal.navigated(tabId, url),
  visited: (tabId, url) => saver.navigated(tabId, url),
})
providers.submitIdentifier = (target, username, form, signal) => autofill.submitIdentifier(target, username, form, signal)
const watchSignIn = (tabId: number, on: boolean, chain: boolean, frameId?: number) => {
  const msg = { type: "db:signin-active" as const, on, ...(on && chain ? { chain: true as const } : {}) }
  void (frameId === undefined ? chrome.tabs.sendMessage(tabId, msg) : chrome.tabs.sendMessage(tabId, msg, { frameId })).catch(() => {})
}
providers.onActive = (tabId, on) => watchSignIn(tabId, on || autofill.automatic(tabId), on)
autofill.onAutomatic = (tabId, on) => watchSignIn(tabId, on || providers.armed(tabId), providers.armed(tabId))
providers.onStart = (tabId) => {
  sso.forgetTab(tabId)
  void autofill.stopAutomatic(tabId)
}
providers.onUsed = (origin, ref, p) => {
  autofill.noteUsed(origin, ref, p ? providerOrigins(p) : [])
}
providers.onFilled = (origin) => autofill.forgetList(origin)
saver.formFrames = (tabId) => forms.reported(tabId)
saver.formFilledFrom = (tabId) => forms.filledFrom(tabId)
let agentLogins: AgentLogins | undefined
saver.signedIn = (tabId, site) => {
  agentLogins?.signedIn(tabId)
  void providers.signedIn(tabId)
  void autofill.signedIn(tabId)
  void universal.signedIn(tabId)
  void autofill.learnFlow(tabId, site)
  void learner.signedIn(tabId, site)
  void siteIcons.used(tabId, site)
}
// After a fill (or a sign-in, above), the site's own icon, kept for the rows (bg/site-icons.ts).
autofill.filled = (tabId, site) => { universal.clearPendingRecheck(tabId); void siteIcons.used(tabId, site) }
passkeys.listen()
listenFillDoors((tabId, frameId) => recipes.allow(tabId, frameId))

function title(status: Status): string {
  switch (status.state) {
    case "ready":
      return "Deadbolt"
    case "locked":
      return "Deadbolt is locked"
    case "not-set-up":
      return ownVault(status) ? "Set up Deadbolt" : "Deadbolt isn't set up yet"
    case "unavailable":
      return "Deadbolt couldn't start"
  }
  if (DEADBOLT_NATIVE) {
    if (status.state === "not-installed") return "Deadbolt: run `deadbolt browser install`"
    if (status.state === "stopped") return "Deadbolt isn't running"
    return "Deadbolt isn't connected"
  }
  return "Deadbolt"
}

// `deadbolt update` replaced an unpacked copy (`hello`), or Chrome has the
// store's next build (`onUpdateAvailable`): reload once nothing waits on the
// user (bg/reload.ts). Every ceremony counts: a fill menu or a pick's fill,
// an identity or card menu, a save offer or a submitted login kept for one, a
// passkey prompt, a sign-in session, a provider chain, the corner offer, a
// recording. Each of those asks again when it finishes (see the message
// handler below), and the reloader's own retry covers the rest.
const reloader = new Reloader({
  beforeReload: () => universal.closeAll(),
  busy: () =>
    autofill.busy() ||
    forms.busy() ||
    saver.busy() ||
    passkeys.busy() ||
    providers.busy() ||
    signInWith.busy() ||
    universal.busy() ||
    learner.busy() ||
    (agentLogins?.busy() ?? false),
})
agentLogins = new AgentLogins(host, autofill, {
  hasPasskeyPrompt: (tabId) => passkeys.prompt(tabId) !== undefined,
  providerChainActive: (tabId) => providers.active(tabId),
  onIdle: () => void reloader.idle(),
})
if (DEADBOLT_NATIVE) {
  const native = host as Host
  native.onLogin((login) => void agentLogins!.handle(login))
  native.onHello((hello) => void reloader.hello(hello.extensionVersion))
}
reloader.listen()

host.onChange((status, change) => {
  void chrome.runtime.sendMessage({ type: "db:status", status, ...(change ? { change } : {}) } satisfies StatusChanged).catch(() => {})
  void chrome.action.setTitle({ title: title(status) }).catch(() => {})
})

async function handle(message: ToBackground, sender: chrome.runtime.MessageSender): Promise<unknown> {
  switch (message.type) {
    case "db:provider-check":
      return providers.check(sender)
    case "db:signin-check":
      return universal.check(sender, message.signal, message.provider === true)
    case "db:signin-signout":
      return universal.signedOut(sender)
    case "db:signin-stop":
      if (sender.tab?.id !== undefined) providers.stop(sender.tab.id)
      if (sender.tab?.id !== undefined && message.chainOnly !== true) return autofill.stopAutomatic(sender.tab.id)
      return
    case "db:query":
      if (sender.tab?.id !== undefined && providers.active(sender.tab.id)) return { rows: 0 }
      // A frame's passive focus doesn't take the page's one surface from its corner offer; an explicit click or ask in a verified login frame does.
      if (sender.tab?.id !== undefined && sender.frameId !== 0 && message.explicit !== true && message.force !== true && universal.showing(sender.tab.id)) return { rows: 0, deferred: true }
      return autofill.query(sender, message.roles, message.focused, message.form, message.explicit === true || message.force === true, message.identifier, message.again === true, message.kind, message.rules, message.pageAccount, message.box, message.asksNew, message.teach === true)
    case "db:page":
      return Promise.all([
        Array.isArray(message.roles) && saver.page(sender, message.kind, message.roles),
        autofill.page(sender, message.kind, message.roles, message.form, message.stepped === true, message.idEmpty === true, message.asksNew === true).then((accepted) => {
          if (accepted && sender.tab?.id !== undefined) agentLogins?.settled(sender.tab.id, sender.frameId ?? 0)
        }),
      ]).then(() => {})
    case "db:forms-query":
      return forms.query(sender, message.kind, message.form, message.section, message.explicit === true, message.box, message.roles)
    case "db:forms-page":
      return forms.page(sender, message.kinds, message.form)
    case "db:settled":
      if (sender.tab?.id !== undefined) agentLogins?.settled(sender.tab.id)
      await saver.settled(sender)
      return sso.settled(sender)
    case "db:sso-account":
      return sso.notedAccount(sender, message.account, message.chooser !== false)
    case "db:sso-intent":
      return sso.notedIntent(sender, message.provider)
    case "db:capture":
      await Promise.all([saver.capture(sender, message), sso.notedCapture(sender, message)])
      return
    case "db:generated-edited":
      return saver.edited(sender, message.generated)
    case "db:failed":
      return saver.failed(sender, message.submission)
    case "db:form-capture":
      return saver.formCapture(sender, message)
    case "db:form-outcome":
      return saver.formOutcome(sender, message.submission, message.ok === true)
    case "db:submitted":
      return autofill.submitted(sender)
    // A frame's field is a login's or a card's: each asks only about its own open menu.
    case "db:menu-away":
      await Promise.all([autofill.menuAway(sender, message.dismissed === true), forms.menuAway(sender)])
      return
    case "db:menu-move": {
      const moved = await Promise.all([autofill.menuMove(sender, message.box), forms.menuMove(sender, message.box)])
      return moved.some(Boolean)
    }
    case "db:learn-step":
      return learner.step(sender, String(message.session), message.step)
    case "db:learn-events":
      return learner.events(sender, String(message.session), message.events, message.words)
    case "db:recipes-ask":
      return recipes.forFrame(sender)
    case "db:recipe-learn":
      return recipes.learned(sender, message.recipe, message.form)
    // The save offer's surface uses the menu's messages with a token of its own (see bg/save.ts).
    case "db:menu-close":
      if (passkeys.surface.owns(message.token)) return passkeys.surface.closed(message.token, sender, message.dismissed === true)
      if (universal.owns(message.token)) return universal.closed(message.token, sender, message.dismissed === true)
      if (saver.ownsSurface(message.token)) return saver.surfaceClosed(String(message.token), sender)
      if (forms.owns(message.token)) return forms.menuClose(String(message.token), sender)
      return autofill.menuClose(String(message.token), message.dismissed === true, sender)
    case "db:menu-load":
      if (passkeys.surface.owns(message.token)) return passkeys.surface.load(message.token, sender, String(message.parent))
      if (universal.owns(message.token)) return universal.load(message.token, sender, String(message.parent))
      if (saver.ownsSurface(message.token)) return saver.surfaceLoad(message.token, sender, String(message.parent))
      if (forms.owns(message.token)) return forms.menuLoad(message.token, sender, String(message.parent))
      return autofill.menuLoad(message.token, sender, String(message.parent))
    case "db:menu-pick":
      if (universal.owns(message.token)) return universal.pick(message.token, String(message.ref), sender, false, message.submit)
      if (forms.owns(message.token)) return forms.menuPick(message.token, String(message.ref), sender)
      return autofill.menuPick(message.token, String(message.ref), sender, message.submit)
    case "db:menu-generate":
      return autofill.menuGenerate(message.token, sender)
    case "db:menu-unlock":
      if (universal.owns(message.token)) return universal.menuUnlock(message.token, sender)
      if (forms.owns(message.token)) return forms.menuUnlock(String(message.token), sender)
      return autofill.menuUnlock(String(message.token), sender)
    case "db:menu-signin":
      if (universal.owns(message.token)) return universal.provider(message.token, String(message.ref), sender)
      return autofill.menuSignIn(message.token, String(message.ref), sender)
    case "db:menu-dismiss":
      if (passkeys.surface.owns(message.token)) return passkeys.surface.answer(message.token, sender, { action: "cancel" })
      if (universal.owns(message.token)) return universal.dismiss(message.token, sender)
      if (saver.ownsSurface(message.token)) return saver.surfaceDismiss(message.token, sender)
      if (forms.owns(message.token)) return forms.menuDismiss(message.token, sender)
      return autofill.menuDismiss(message.token, sender)
    case "db:menu-resize":
      if (passkeys.surface.owns(message.token)) return passkeys.surface.resize(message.token, sender, Number(message.height))
      if (universal.owns(message.token)) return universal.resize(message.token, sender, Number(message.height), message.width, message.mode, message.lift)
      if (saver.ownsSurface(message.token)) return saver.surfaceResize(message.token, sender, Number(message.height), message.width, message.mode, message.lift)
      if (forms.owns(message.token)) return forms.menuResize(message.token, Number(message.height), sender, message.width, message.mode, message.lift)
      return autofill.menuResize(message.token, Number(message.height), sender, message.width, message.mode, message.lift)
    case "db:surface-choose":
      return ["save", "later", "never", "new"].includes(message.choice) && saver.ownsSurface(message.token)
        ? saver.surfaceChoose(message.token, sender, message.choice, message.accountRef)
        : { ok: false, message: "This offer has expired.", gone: true }
    case "db:popup-load": {
      if (!fromExtensionPage(sender, "popup.html")) return null
      // Its cards and addresses load beside its logins, for the origin the logins did.
      await host.reconnectNow()
      // The local unlock and setup screens don't need a page scan.
      if (!DEADBOLT_NATIVE && host.status.state !== "ready") return { status: host.status, accounts: [] }
      // First: a tab given its script here has reported its forms by the time they're read below, so this very popup offers to fill them.
      const unreachable = await unreachableTab(message.tabId, host.status.state)
      const page = await topTarget(message.tabId)
      const origin = host.status.state === "ready" ? page.target?.origin : undefined
      const [reply, formItems]: [PopupReply, PopupForms | undefined] = await Promise.all([
        autofill.popupLoad(message.tabId, page),
        origin ? forms.popupState(message.tabId, origin, autofill.showsLogin(message.tabId)) : undefined,
      ])
      if (unreachable && !reply.unfillable) reply.unreachable = true
      if (origin && reply.accounts && reply.status.state === "ready") reply.accounts = [...reply.accounts, ...(await universal.popupProviderAccounts(message.tabId, origin, reply.accounts))]
      if (formItems && reply.status.state === "ready" && !reply.unfillable && !reply.error) reply.forms = formItems
      const offer = reply.status.state === "ready" ? saver.pending(message.tabId) : undefined
      const passkey = reply.status.state === "ready" ? passkeys.prompt(message.tabId) : undefined
      const savingOff = reply.status.state === "ready" ? await saver.savingOff(message.tabId) : undefined
      return { ...reply, ...(offer ? { offer } : {}), ...(passkey ? { passkey } : {}), ...(savingOff ? { savingOff } : {}) }
    }
    case "db:popup-record":
      return fromExtensionPage(sender, "popup.html") ? learner.status(message.tabId) : null
    case "db:popup-learn":
      if (!fromExtensionPage(sender, "popup.html")) return { ok: false, message: "" }
      return message.on ? learner.start(message.tabId) : learner.stop(message.tabId, "stopped")
    case "db:popup-recorded":
      if (!fromExtensionPage(sender, "popup.html") || !["download", "delete", "dismiss"].includes(message.action)) return { ok: false, message: "" }
      return learner.recorded(message.tabId, message.action)
    case "db:popup-signin":
      return fromExtensionPage(sender, "popup.html") ? universal.popupSignIn(message.tabId, String(message.ref)) : { ok: false, message: "" }
    case "db:popup-fill":
      return fromExtensionPage(sender, "popup.html") ? autofill.popupFill(message.tabId, String(message.ref), message.expected && { origin: message.expected.origin, documentId: message.expected.documentId, submit: message.expected.submit === true }) : { ok: false, message: "" }
    case "db:popup-form-fill":
      if (!fromExtensionPage(sender, "popup.html") || (message.kind !== "card" && message.kind !== "identity")) return { ok: false, message: "" }
      return forms.popupFill(message.tabId, message.kind, String(message.ref))
    case "db:popup-card-copy":
      return fromExtensionPage(sender, "popup.html") ? forms.popupCopyCard(message.tabId, String(message.ref), message.field) : { ok: false, message: "" }
    case "db:popup-offer":
      return fromExtensionPage(sender, "popup.html") && ["save", "later", "never", "new"].includes(message.choice)
        ? saver.choose(message.tabId, String(message.id), message.choice, message.accountRef)
        : { ok: false, message: "" }
    case "db:popup-saving-on":
      return fromExtensionPage(sender, "popup.html") ? saver.savingOn(message.tabId) : false
    case "db:popup-recipe-reset":
      return fromExtensionPage(sender, "popup.html") ? recipes.reset(message.tabId) : false
    case "db:open-app":
      if (!fromExtensionPage(sender, "popup.html")) return false
      if (host instanceof LocalVault) return chrome.tabs.create({ url: chrome.runtime.getURL(VAULT_PAGE) }).then(() => true, () => false)
      return host.openApp().then(
        () => true,
        () => false,
      )
    case "db:popup-unlock":
      if (!fromExtensionPage(sender, "popup.html")) return { ok: false, app: false }
      if (host.capabilities.includes("unlock-prompt")) {
        return host.unlockPrompt().then(
          (reply) => ({ ok: true, app: reply.app }),
          (err) => {
            reconcile(host, err)
            return { ok: false, app: false, cancelled: err instanceof HostError && err.code === "cancelled", message: unlockFailure(err) }
          },
        )
      }
      if (host instanceof LocalVault) return { ok: false, app: false }
      return host.openApp().then(
        () => ({ ok: true, app: true }),
        () => ({ ok: false, app: false }),
      )
    case "db:vault":
      if (!(host instanceof LocalVault) || !(fromExtensionPage(sender, VAULT_PAGE) || fromExtensionPage(sender, "popup.html"))) return null
      if (typeof message.request?.type !== "string") return null
      if (message.request.type === "lock") return host.lock().then(() => ({ ok: null }))
      return host.page(message.request)
    case "db:auto-lock":
      if (!(fromExtensionPage(sender, VAULT_PAGE) || fromExtensionPage(sender, "popup.html"))) return null
      if (message.set) await writeAutoLock(message.set)
      return readAutoLock()
  }
}

chrome.runtime.onMessage.addListener((message: ToBackground, sender, respond) => {
  if (typeof message?.type !== "string" || !message.type.startsWith("db:") || message.type === ("db:status" as string)) return
  if (message.type === "db:diag") {
    if (sender.id !== chrome.runtime.id || sender.tab?.incognito) return
    if (message.event === "content_error") {
      diag("content_error", "content", message.reason, sender.url, { line: message.line })
    } else if (fromExtensionPage(sender, "menu.html")) {
      diag(message.event, message.corner ? "corner" : "inline", message.reason, sender.tab?.url)
    }
    return
  }
  // A worker that just woke for a page's own message has no record of the tab's
  // top page: take this one, so the page's next history move is measured from it
  // and a re-render of the same URL isn't a new page (see bg/pages.ts).
  if ((sender.frameId ?? 0) === 0 && sender.tab?.id !== undefined) {
    const url = senderOrigin(sender)?.href
    if (url) pages.seen(sender.tab.id, url)
  }
  handle(message, sender).then(
    (reply) => {
      respond(reply ?? null)
      // A menu closed, a pick filled, a submit captured: whatever waited on
      // the user may be done, so ask the reloader (nothing pending costs a look).
      void reloader.idle()
    },
    (err) => {
      diag("bg_error", "bg", failure(err))
      respond(null)
      void reloader.idle()
    },
  )
  return true
})

chrome.tabs.onRemoved.addListener((tabId) => {
  agentLogins?.closed(tabId)
  sso.closed(tabId)
  void providers.closed(tabId)
  universal.forgetTab(tabId)
  autofill.forgetTab(tabId)
  recipes.forgetTab(tabId)
  forms.forgetTab(tabId)
  saver.forgetTab(tabId)
  signInWith.forgetTab(tabId)
  learner.forgetTab(tabId)
  pages.forget(tabId)
  // A closed tab's menu, offer or ceremony is done: the next idle boundary for a waiting reload.
  void reloader.idle()
})
chrome.webNavigation.onBeforeNavigate.addListener((d) => {
  sso.beforeNavigate(d)
})
chrome.webNavigation.onCommitted.addListener((d) => {
  agentLogins?.navigated(d)
  sso.navigated(d)
  providers.navigated(d)
  void autofill.navigated(d)
  forms.navigated(d)
  // A page back from the back/forward cache has no DOMContentLoaded: wait for navigated so a by-hand exit stops before loaded broadcasts.
  void learner.navigated(d).then(() => learner.loaded(d))
  if (d.frameId === 0) {
    pages.committed(d.tabId, d.url)
    recipes.forgetTab(d.tabId)
    void universal.navigated(d.tabId)
    saver.navigated(d.tabId, d.url, d.transitionType)
    signInWith.navigated(d.tabId, d.url)
  }
})
// A sign-in with a provider: its popup follows it, and its pages get told the account to point at.
chrome.webNavigation.onCreatedNavigationTarget.addListener((d) => {
  sso.opened(d)
  void learner.opened(d)
  if (providers.active(d.sourceTabId)) void providers.opened(d)
  else signInWith.opened(d.sourceTabId, d.tabId)
})
chrome.webNavigation.onDOMContentLoaded.addListener((d) => {
  void learner.loaded(d)
  if (providers.armed(d.tabId)) {
    watchSignIn(d.tabId, true, true, d.frameId)
    if (providers.active(d.tabId)) void providers.loaded(d)
  } else {
    void autofill.isAutomatic(d.tabId).then((on) => {
      if (on && !providers.armed(d.tabId)) watchSignIn(d.tabId, true, false, d.frameId)
    })
    void signInWith.loaded(d)
  }
})
chrome.webNavigation.onHistoryStateUpdated.addListener((d) => {
  void learner.navigated(d)
  if (providers.active(d.tabId)) { providers.navigated(d); void providers.loaded(d) }
  else void signInWith.loaded(d)
  // The top page moved without loading a document: its corner offer and any
  // capture waiting to be judged are the page before it's (see bg/pages.ts).
  pages.moved(d)
})

void host.connect()
// A new install opens the vault page, where this device is set up.
chrome.runtime.onInstalled.addListener((details) => {
  if (host instanceof LocalVault && details.reason === "install") void chrome.tabs.create({ url: chrome.runtime.getURL(VAULT_PAGE) })
})
// The tabs open before this build loaded get its content script (bg/reinject.ts).
void reinjectOnce()
