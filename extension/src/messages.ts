export type { CredentialSignal } from "./protocol"

// Messages inside the extension: content scripts, the inline menu, the
// popup and the vault page all talk to the background worker, which alone
// talks to the vault (bg/local.ts). Secrets appear only in FillValues, sent
// by the background to the one document and form the user chose to fill, in
// a capture, sent by a content script after the user submitted a login form,
// and in the vault page's own requests.

import type { LearnSession, LearnStep, TimelineEvent } from "./learn"
import type { AutoLock } from "./bg/auto-lock"
import type { StoredIcon } from "./ui/icon-store"
import type { Account, CardCopyField, CardField, Change, FieldRules, FormCard, FormField as HostField, FormIdentity, FormKind, HostStatus, IdentityField } from "./protocol"

export type FieldRole = "username" | "email" | "phone" | "password" | "new-password" | "otp" | "captcha"
export type SurfaceKind = "login" | "signup" | "change-password" | "reset" | "mfa"
/** What Deadbolt's in-page surface shows: the account list, a pill on a field or at the top right, or the save offer. */
export type SurfaceMode = "accounts" | "pill" | "save" | "signin" | "passkey"

/** Roles the inline menu opens on; on a new-password box, only in sign-up and change-password forms. */
export const MENU_ROLES: FieldRole[] = ["username", "email", "phone", "password", "otp", "new-password"]
/** Forms whose new-password boxes get a generated password. */
export const GENERATE_KINDS: SurfaceKind[] = ["signup", "change-password"]
export const IDENTIFIER_ROLES: FieldRole[] = ["username", "email", "phone"]
/** A username that's a phone number (digits, with + ( ) . - and spaces), the only kind a phone box takes. */
export const phoneLike = (username: string | undefined) => !!username && /^\+?[\d\s().-]{7,24}$/.test(username.trim()) && (username.match(/\d/g)?.length ?? 0) >= 7
/** Roles a fill can write. */
export const FIELD_ROLES: FieldRole[] = ["username", "email", "phone", "password", "new-password", "otp"]

/**
 * What an identity or payment field takes, named by its HTML autocomplete
 * token (see content/forms.ts). `country` covers country and country-name.
 */
export const IDENTITY_ROLES = [
  "name", "honorific-prefix", "given-name", "additional-name", "family-name", "email", "tel", "tel-national", "tel-country-code",
  "organization", "organization-title", "street-address", "address-line1", "address-line2", "address-line3", "address-level1",
  "address-level2", "postal-code", "country", "bday", "bday-day", "bday-month", "bday-year",
] as const
export const CARD_ROLES = ["cc-name", "cc-given-name", "cc-family-name", "cc-number", "cc-exp", "cc-exp-month", "cc-exp-year", "cc-csc", "cc-type"] as const
export type IdentityRole = (typeof IDENTITY_ROLES)[number]
export type CardRole = (typeof CARD_ROLES)[number]
export type FormRole = IdentityRole | CardRole
export const FORM_ROLES: FormRole[] = [...IDENTITY_ROLES, ...CARD_ROLES]
export const formKindOf = (role: FormRole): FormKind => ((CARD_ROLES as readonly string[]).includes(role) ? "card" : "identity")
/** `roles` if it's a list, less anything that isn't one of `allowed`. */
export function cleanRoles<T extends string>(roles: unknown, allowed: readonly T[]): T[] {
  return Array.isArray(roles) ? roles.filter((r): r is T => allowed.includes(r)) : []
}

/** The host fields each role needs. */
export const FIELDS_FOR: Record<FormRole, HostField[]> = {
  name: ["given-name", "additional-name", "family-name"],
  "honorific-prefix": ["honorific"],
  "given-name": ["given-name"],
  "additional-name": ["additional-name"],
  "family-name": ["family-name"],
  email: ["email"],
  tel: ["phone", "country"],
  "tel-national": ["phone", "country"],
  "tel-country-code": ["phone", "country"],
  organization: ["organization"],
  "organization-title": ["job-title"],
  "street-address": ["address-line1", "address-line2", "address-line3"],
  "address-line1": ["address-line1"],
  "address-line2": ["address-line2"],
  "address-line3": ["address-line3"],
  "address-level1": ["region", "country"],
  "address-level2": ["city"],
  "postal-code": ["postal-code"],
  country: ["country"],
  bday: ["birthday"],
  "bday-day": ["birthday"],
  "bday-month": ["birthday"],
  "bday-year": ["birthday"],
  "cc-name": ["cardholder"],
  "cc-given-name": ["cardholder"],
  "cc-family-name": ["cardholder"],
  "cc-number": ["number"],
  "cc-exp": ["expiry"],
  "cc-exp-month": ["expiry"],
  "cc-exp-year": ["expiry"],
  "cc-csc": ["cvv"],
  "cc-type": ["brand"],
}

/** Every host field the roles need, once each. */
export const fieldsFor = (roles: FormRole[]) => [...new Set(roles.flatMap((r) => FIELDS_FOR[r]))]

/** Host fields that make the daemon ask for Touch ID. */
export const VERIFIED_FIELDS: HostField[] = ["number", "cvv"]

/** A card's `YYYY-MM` as the card shows it and a form takes it: `MM/YY`. */
export const shortExpiry = (expiry: string) => (/^[0-9]{4}-[0-9]{2}$/.test(expiry) ? `${expiry.slice(5, 7)}/${expiry.slice(2, 4)}` : expiry)

/** How the menu names what an identity fills, by role, in the order it lists them. */
export const FILLS_WORD: Partial<Record<FormRole, string>> = {
  name: "name", "honorific-prefix": "name", "given-name": "name", "additional-name": "name", "family-name": "name",
  email: "email", tel: "phone", "tel-national": "phone", "tel-country-code": "phone", organization: "company", "organization-title": "company",
  "street-address": "address", "address-line1": "address", "address-line2": "address", "address-line3": "address", "address-level1": "address",
  "address-level2": "address", "postal-code": "address", country: "address", bday: "birthday", "bday-day": "birthday", "bday-month": "birthday", "bday-year": "birthday",
}
const FILLS_ORDER = ["name", "email", "phone", "company", "address", "birthday"]

/**
 * What an identity with values for `has` (host field names) fills of a
 * section with these roles, in words. A role counts when the identity has
 * its own field (a phone box needs the phone, not just the country).
 */
export function fillsWords(roles: FormRole[], has: string[]): string[] {
  const words = new Set<string>()
  for (const r of roles) {
    const own = FIELDS_FOR[r].filter((f) => f !== "country" || r === "country")
    const word = FILLS_WORD[r]
    if (word && own.some((f) => has.includes(f))) words.add(word)
  }
  return FILLS_ORDER.filter((w) => words.has(w))
}

/** An identity's or card's values, by the host's field names (see FIELDS_FOR). */
export type FormValues = Record<string, string>

export interface FillValues {
  username?: string
  password?: string
  totp?: string
  /** A generated password, for every new-password box. */
  newPassword?: string
}

/** The window event that tells a content script orphaned by a reload to retire (content/lifetime.ts, bg/reinject.ts). */
export const RETIRE = "deadbolt:retire"

/** Where the extension stands with Deadbolt, as the popup and menus show it. */
export type Status =
  | { state: "connecting" }
  | { state: "not-installed" }
  | { state: "disconnected"; message: string }
  /** The daemon went away (quit, or restarting for an update): nothing is locked, there's nothing to ask. The host says `started` when one is back. */
  | { state: "stopped" }
  /** `touchId`: locked, and Touch ID can unlock it now. `enroll` (with locked): unlocked, but this browser profile isn't connected yet; the unlock row connects it. */
  /** `device`: the vault is this extension's own (bg/local.ts): it's set up, unlocked and locked here. */
  | { state: Exclude<HostStatus, "ready">; detail?: string; touchId?: boolean; enroll?: true; device?: true }
  | { state: "ready"; version: string; device?: true }

/** Whether the status is of this extension's own vault (bg/local.ts). */
export const ownVault = (status: Status): boolean => "device" in status && status.device === true

/** Value-free provider step; its opaque handle fixes the controls before an RPC. */
export interface ProviderReport {
  /** `identifier`: an email-first sign-in's first step (a username box alone) and no provider button yet: `form` and `roles` name it. */
  kind: "entry" | "chooser" | "form" | "passkey" | "stop" | "success" | "identifier"
  action?: string
  form?: number
  roles?: FieldRole[]
  /** `choose`: an unlinked site's chooser shows the provider's sharing notice; the person picks their own tile (see ProviderChain). */
  reason?: "consent" | "phone" | "sms" | "security-key" | "captcha" | "unknown" | "choose"
  approval?: string
}

export type ToBackground =
  | import("./diagnostics").DiagnosticMessage
  | { type: "db:provider-check" }
  // content script
  /**
   * `explicit`: the user clicked into the field or pressed ↓ in it, rather
   * than just focusing it. `identifier`: on a password or code field, what
   * the form's username or email box holds, so the menu can narrow to the
   * login it names (see Autofill.query). It stays in the extension. Only a
   * username the user typed (or Deadbolt filled) is sent as it.
   * `pageAccount`: on a password or code field with no `identifier`, the
   * account a provider's own sign-in page shows (accounts.google.com's chip
   * or hidden username, see isAccountPage). The background takes it only
   * from such a page's exact https origin, and it only narrows the menu,
   * never hides it. `again`: the user pressed ↓ or clicked the field a
   * second time, asking for the whole list. `rules`: on a new-password box,
   * what the page asks of the password. From a frame, `box` is where the
   * field shows in the frame's viewport, so the menu can open in the top
   * page under it (see Autofill.query).
   */
  /** `force`: the user asked for the list itself (the field's keyhole, or ↓): it opens over a corner sign-in offer too. */
  | { type: "db:query"; roles: FieldRole[]; focused: FieldRole; form: number; kind: SurfaceKind | null; rules?: FieldRules; explicit?: boolean; again?: boolean; identifier?: string; pageAccount?: string; box?: Box; asksNew?: boolean; teach?: boolean; force?: boolean }
  /** `stepped`: since the last fill in this document, the user submitted or the filled fields went. */
  /** `idEmpty`: the form has a username or email box and it's empty (a "Use a different account" step). */
  | { type: "db:page"; kind: SurfaceKind | null; roles: FieldRole[]; form: number; stepped: boolean; idEmpty?: boolean; asksNew?: boolean }
  /** The top page may have finished a sign-in step: it showed no login form for a moment, or moved on to a code step. */
  | { type: "db:settled" }
  /** `kind` and `roles`: the submitted form's, to tell it if it shows again. */
  /** `generated`: the new password is the one generated under that id, so it isn't sent. `submission`: this document's count of submits. */
  | { type: "db:generated-edited"; generated: string }
  | { type: "db:capture"; username?: string; password?: string; newPassword?: string; generated?: string; title: string; kind: SurfaceKind | null; roles: FieldRole[]; submission: number }
  /** The form submitted as `submission` still shows, five seconds on: the sign-in failed. */
  | { type: "db:failed"; submission: number }
  /**
   * The user submitted identity or card fields they typed into (see
   * readSubmitted): their values, never a security code, to offer to save
   * them once the submit goes through. `submission`: this document's count
   * of such submits. Sent only on the user's own trusted submit.
   */
  | { type: "db:form-capture"; card?: Partial<Record<CardField, string>>; identity?: Partial<Record<IdentityField, string>>; submission: number }
  /** How the form submitted as `submission` went: its fields went away (`ok`), or it shows it was turned down. */
  | { type: "db:form-outcome"; submission: number; ok: boolean }
  /** The user themselves submitted a login form here: a trusted click on its submit control, or Enter in one of its fields. */
  | { type: "db:submitted" }
  | { type: "db:menu-close"; token: string; dismissed?: boolean }
  /**
   * From a frame whose login field's menu the background opened in the top
   * page: the user typed in the field, clicked elsewhere in the frame, or
   * (`dismissed`) pressed esc. The menu goes.
   */
  | { type: "db:menu-away"; dismissed?: boolean }
  /**
   * From the same frame: the field moved or changed size inside the frame
   * (its form reflowed, a hint came in above it, a box opened around it),
   * and `box` is where it shows in the frame now. The menu follows it there,
   * or goes when it doesn't show through every frame above.
   */
  | { type: "db:menu-move"; box: Box }
  /**
   * The user clicked into an identity or card field (see content/forms.ts):
   * the menu for it. `section` names the field's section in form snapshot
   * `form`. From a frame, `box` is where the field shows in the frame's
   * viewport, so the menu can open in the top page under it.
   */
  | { type: "db:forms-query"; kind: FormKind; form: number; section: string; roles: FormRole[]; explicit?: boolean; box?: Box }
  /** The identity and card sections this frame's forms have now, for card fills that span frames. */
  | { type: "db:forms-page"; kinds: FormKind[]; form: number }
  /** A step of the recording `session`, from this frame. Answers a LearnTaken. */
  | { type: "db:learn-step"; session: string; step: LearnStep }
  /** What the user did in this frame since its last batch, for the recording's timeline, and salted digests of words typed since (see Words). Answers a LearnTaken. */
  | { type: "db:learn-events"; session: string; events: TimelineEvent[]; words?: string[] }
  /** The forms taught on this frame's exact origin (see content/recipe.ts): JSON, as the host lists them; null to ask again later. */
  | { type: "db:recipes-ask" }
  /** The recipe made from the fields the user asked to fill by hand here, in form snapshot `form`: kept on the login a pick fills them with (bg/recipes.ts). */
  | { type: "db:recipe-learn"; recipe: string; form: number }
  // inline menu
  /** `parent`: the origin of the parent window that handed the menu its token. */
  | { type: "db:menu-load"; token: string; parent: string }
  | { type: "db:menu-pick"; token: string; ref: string; submit?: boolean }
  | { type: "db:menu-generate"; token: string }
  /** The user picked "Unlock Deadbolt" in the locked menu (see bg/unlock.ts). Answers with a PickReply. */
  | { type: "db:menu-unlock"; token: string }
  /** The user picked a "Sign in with …" row: point at the site's button for it (see SignInReply). */
  | { type: "db:menu-signin"; token: string; ref: string }
  | { type: "db:menu-dismiss"; token: string }
  /** The size the surface needs; with `mode`, the mode it's folding into (only ever "pill"). */
  | { type: "db:menu-resize"; token: string; height: number; width?: number; mode?: SurfaceMode; lift?: number }
  /** The save offer in the page was answered. "later" only puts the surface away: the toolbar keeps the offer. */
  | { type: "db:surface-choose"; token: string; choice: OfferChoice; accountRef?: string | null }
  /** `signal`: what of a sign-in the page shows (content.ts askAboutSignIn); `provider`: a provider button among it. */
  | { type: "db:signin-check"; signal?: string; provider?: boolean }
  | { type: "db:signin-signout" }
  | { type: "db:signin-stop"; chainOnly?: true }
  // popup
  | { type: "db:popup-load"; tabId: number }
  | { type: "db:popup-signin"; tabId: number; ref: string }
  | { type: "db:sso-account"; account: string; chooser?: boolean }
  /** A trusted click on a site's "Sign in with <provider>" control (provider id only, never page text). */
  | { type: "db:sso-intent"; provider: string }
  | { type: "db:popup-fill"; tabId: number; ref: string; expected?: { origin: string; documentId: string; submit: boolean } }
  /** Fill the tab's card or identity fields from the popup's row. Answers with a PickReply. */
  | { type: "db:popup-form-fill"; tabId: number; kind: FormKind; ref: string }
  /** Copy one field of a card from the popup's row. Answers with a CopyReply. */
  | { type: "db:popup-card-copy"; tabId: number; ref: string; field: CardCopyField }
  /** `id`: the offer the popup showed; any other gets nothing. */
  | { type: "db:popup-offer"; tabId: number; id: string; choice: OfferChoice; accountRef?: string | null }
  /** Turn saving back on for the tab's site after "Never for this site". */
  | { type: "db:popup-saving-on"; tabId: number }
  /** "Reset learned form": the tab's site forgets the form it was taught on this page. */
  | { type: "db:popup-recipe-reset"; tabId: number }
  /** Whether the tab is recording, or has a recording waiting for Download or Delete. Answers with a Recording. */
  | { type: "db:popup-record"; tabId: number }
  /** Start or stop recording the tab. Answers with a LearnReply. */
  | { type: "db:popup-learn"; tabId: number; on: boolean }
  /** The tab's finished recording: its log for Download (a RecordedReply), or Delete it, or put it away. */
  | { type: "db:popup-recorded"; tabId: number; action: "download" | "delete" | "dismiss" }
  /** "Open Deadbolt": bring the app's window forward (bg/host.ts). Answers whether it opened. */
  | { type: "db:open-app" }
  /** "Unlock Deadbolt" from the locked toolbar popup: triggers quick unlock or opens the app. */
  | { type: "db:popup-unlock" }
  // the extension's own vault (bg/local.ts), from the vault page and the popup
  /** One request for the vault (crates/ext-core's `Page`). Answers with a PageReply. */
  | { type: "db:vault"; request: { type: string; [key: string]: unknown } }
  /** The auto-lock setting (bg/auto-lock.ts), changed when `set` is given. Answers with it. */
  | { type: "db:auto-lock"; set?: AutoLock }
  // passkeys (bg/passkeys.ts): the content script relays the page's hook
  /** `request`: the hook's id for the call; `options`: the page's options, checked in the background. */
  | { type: "pk:get" | "pk:create"; request: number; options: unknown; allowed: boolean }
  | { type: "pk:cancel"; request: number }
  | { type: "pk:surface-choose"; token: string; choice: PasskeyChoice }
  | { type: "pk:capabilities" }
  | { type: "pk:signal"; options: unknown }
  /** The popup's answer to the passkey prompt `id`. */
  | { type: "pk:popup-choose"; tabId: number; id: string; choice: PasskeyChoice }

export type ToContent =
  | { type: "db:passkey-surface"; token: string }
  /** Deadbolt is ready: the document's autofill sign-in the browser got while it wasn't asks again (see Passkeys.later). */
  | { type: "db:passkey-retry" }
  /** `home`: a chain from a provider account on an unlinked site, held to these origins of its home's site (see ProviderChain). */
  | { type: "db:provider-probe"; session: string; provider: string; site: string; account?: string; entry?: boolean; home?: string[]; verifiedHome?: true }
  | { type: "db:provider-act"; session: string; action: string; values?: FillValues }
  /** `hold`: the chain waits for the person (to pick their account); their clicks don't stop it, and the pill fades. */
  | { type: "db:provider-status"; session: string; label: string; done?: boolean; hold?: true }
  /** Arms or disarms content-script gesture stops for this tab so idle tabs never wake the service worker on clicks. */
  | { type: "db:signin-active"; on: boolean; chain?: true }
  /**
   * `form` is the form snapshot the fill was chosen for; a changed form gets
   * nothing. `approval` names the fields db:approve said may be filled: only
   * those are written.
   */
  /**
   * `generated`: the id of the generated password in `values`, kept by the
   * daemon once the page has it. `notice`: a sign-in session's step filled
   * without a pick shows a pill on the field, with this token for its frame.
   */
  | { type: "db:fill"; values: FillValues; form: number; approval: string; generated?: string; intoPassword?: true; notice?: string; automatic?: true; agent?: true; account?: string }
  /** The daemon kept the generated password filled under this id: a submit names it by id from now on. */
  | { type: "db:generated"; generated: string }
  /**
   * Which of the form's fields may be filled now (see Approved). With
   * `measure`, for a frame: where they show, and only if they all do. With
   * `sameSite`, a frame whose every frame up to the top page is its site
   * (see sameSiteTop): its fields get a top page's field checks, without the
   * visibility reading, which the frames above take of the frame instead.
   */
  | { type: "db:approve"; form: number; measure: boolean; sameSite?: boolean }
  /** Where the fields of `approval` show now, if every one of them still does (`sameSite`: as for db:approve). */
  | { type: "db:approved"; approval: string; sameSite?: boolean }
  /**
   * What the top page shows now, to tell whether a sign-in worked (see
   * PageFacts). `username`: the one just submitted, to look for on the page.
   * `shell`: the submit hasn't failed and this is the document that made
   * it, so a single-page app's signed-in shell may count (see pageFacts).
   */
  | { type: "db:probe"; username?: string; shell?: true; agent?: true }
  /** An OAuth popup just closed: re-check whether the opener SPA settled into a signed-in state. */
  | { type: "db:sso-check" }
  /**
   * Point at the site's own "Sign in with <provider>" button, if one shows;
   * answers whether it found one. The user clicks it, never Deadbolt.
   */
  | { type: "db:point"; provider: string }
  /** On the provider's account chooser: point at the tile for this account. Only the provider's own top page gets it. */
  | { type: "db:chooser"; account: string }
  /** Report the login form now, or that there's none. Answers once the background has it. */
  | { type: "db:report" }
  | { type: "db:close-menu"; token: string }
  | { type: "db:resize-menu"; token: string; height: number; width?: number; mode?: SurfaceMode; lift?: number }
  /**
   * The user asked for the account menu (the fill shortcut, or with
   * `context`, "Fill with Deadbolt" in a field's context menu; see
   * bg/doors.ts): on the focused field, or the one the context menu was for.
   */
  | { type: "db:manual-open"; context?: boolean }
  /** The vault unlocked from the open menu `token` (bg/unlock.ts): keyboard focus goes into it, so Enter picks its first login. */
  | { type: "db:menu-resumed"; token: string }
  /**
   * Open the menu under `box` (in this page's viewport), for a login,
   * identity or card field in a frame below; with `mode` "pill", a sign-in
   * session step's pill on that field instead. Top page only.
   */
  | { type: "db:open-at"; token: string; rows: number; box: Box; mode?: "pill" }
  /** The frame's field the open menu `token` is for now shows at `box` in this page (see db:menu-move). Top page only. */
  | { type: "db:move-at"; token: string; box: Box }
  /** Which of the form's identity or card fields may be filled now: those of `section`, or every one of `kind` (see Approved). */
  | { type: "db:forms-approve"; form: number; kind: FormKind; section?: string; measure: boolean }
  /** Where the fields of a forms approval show now, if every one of them still does. */
  | { type: "db:forms-approved"; approval: string }
  /** An identity's or card's values for the fields `approval` named, in form snapshot `form`. */
  | { type: "db:forms-fill"; values: FormValues; form: number; approval: string }
  /**
   * Puts the surface `token` (folded into its pill) out of sight while
   * frames below are measured, and back after (`hold` false): Chromium reads
   * nothing as fully visible while anything shows in the top layer. Answers
   * whether nothing of Deadbolt's shows now; asked about another token (or
   * ""), it touches nothing, unless told to `clear`: then a menu or sign-in
   * offer of Deadbolt's own closes first ("menus"), and a save offer too
   * ("all", the toolbar popup's Fill). Never a passkey prompt, never a pill.
   */
  | { type: "db:hold"; token: string; hold: boolean; clear?: "menus" | "all"; keep?: true }
  /** To a frame: the menu the top page showed for its field went. */
  | { type: "db:menu-gone" }
  /** Open the save offer in the page, with this token for its frame (see bg/save.ts). */
  | { type: "db:surface"; token: string }
  /** To a frame with identity or card fields, right after the user's own submit in the top page: what they hold (a Submitted). */
  | { type: "db:forms-read" }
  /** To the top page: a payment provider's frame below has card fields, so a submit here may carry a card typed there. */
  | { type: "db:forms-frames"; on: boolean }
  | { type: "db:signin-offer"; token: string }
  /** Multi-step automatic sign-in progress forwarded to the active corner pill (see bg/corner-pill.ts). */
  | { type: "db:menu-flow"; token: string; state: FlowState; message?: string }
  | { type: "db:password"; request: string; step: "probe" }
  | { type: "db:password"; request: string; step: "prepare"; username: string; create: boolean }
  | { type: "db:password"; request: string; step: "fill"; password: string }
  | { type: "db:auth-probe"; fresh?: boolean; agent?: true }
  | { type: "db:signin-go"; action: string; account?: string }
  | { type: "db:signin-retry" }
  /**
   * `first`: an automatic session's first step, held to a sign-in's own;
   * `account`: the session's username, which the page may show as its
   * account chip (see content/signin-submit.ts).
   */
  | { type: "db:signin-submit"; form: number; first?: true; account?: string }
  // Can the user see a frame's form? (see shownInPage)
  /**
   * To the frame above: where those boxes show in it, through the element
   * `nonce` names; with `track`, only if a fresh visibility reading of that
   * element says it's unobscured; with `unsandboxed`, only if that element
   * has no `sandbox` attribute.
   */
  | { type: "db:frame-child"; nonce: string; boxes: Box[]; track?: boolean; unsandboxed?: boolean; place?: boolean; allowTopLayer?: boolean }
  /** To the frame below: tell the frame above which element you're in. */
  | { type: "db:frame-announce"; nonce: string }
  /** To every frame of a tab: the learning session it joins, or null when it ends. */
  | { type: "db:learn"; session: LearnSession | null }
  /** To a top page on a site with a saved login: its own SVG icon, sanitized, or null (see content/site-icon.ts). */
  | { type: "db:site-icon" }
  /** The forms taught on this page's origin now (none, after "Reset learned form"). */
  | { type: "db:recipes-set"; recipes: string[] }

/**
 * What the top page shows after a sign-in was submitted, as the content
 * script's answer to db:probe. Only booleans: no page text or values.
 */
export interface PageFacts {
  /** A login, sign-up or change-password form still shows. */
  loginForm: boolean
  /** That form's password box is empty. */
  passwordEmpty: boolean
  /** A code step: the password went through, the sign-in isn't finished. */
  mfa: boolean
  /** A visible error, such as "Incorrect password" or "Too many attempts". */
  error: boolean
  /** A captcha or bot challenge. */
  challenge: boolean
  /** The submitted username shows on the page. */
  account: boolean
  /** A visible Sign out or Log out control. */
  signOut: boolean
  /** The URL looks like a sign-in step (see LOGIN_URL). */
  loginish: boolean
}

/** `db:probe` with `agent: true`: value-free second-factor and safety flags for `bg/agent.ts`. */
export interface AgentFacts extends PageFacts {
  /** `document.hidden` in the top document. */
  hidden: boolean
  /** A visible one-time code input (`role === "otp"`) shows on the page. */
  code: boolean
  /** That code input's prompt describes SMS, email, call or push delivery (`deliveredCode`). */
  delivered: boolean
  /** The page asks for an app-push / mobile notification approval rather than SMS/email code entry. */
  appPush: boolean
  /** The page asks for a passkey or security-key second factor. */
  passkey: boolean
  /** The page or form scope matches `NOT_SIGN_IN` (payment, transfer, delete, disable 2FA, re-authenticate). */
  notSignIn: boolean
}

/** A rectangle in a frame's viewport, in CSS pixels. */
export interface Box {
  left: number
  top: number
  right: number
  bottom: number
}

/** An answer to db:approved or db:frame-child; null when anything doesn't show. */
export interface FrameBoxes {
  boxes: Box[]
}

/**
 * A content script's answer to db:approve: the fields that may be filled,
 * fixed when it answered. A fill asks the host only for their `roles` and
 * writes only into them, never a field that became fillable after.
 */
export interface Approved {
  approval: string
  roles: FieldRole[]
  /** With `measure`: where each field shows in the frame's viewport. */
  boxes?: Box[]
  /** Background only: measured as a same-site frame (see shownInPage). */
  sameSite?: boolean
}

/** A content script's answer to db:forms-approve: which identity or card fields may be filled. */
export interface FormsApproved {
  approval: string
  roles: FormRole[]
  boxes?: Box[]
}

/** A content script's answer to db:forms-fill: the fields it actually wrote. */
export interface FormsAck {
  filled: FormRole[]
}

/** A content script's answer to db:fill: the fields it actually wrote. */
export interface FillAck {
  filled: FieldRole[]
  /** A generated password a new-password box's `pattern` doesn't take: nothing was written. */
  rejected?: boolean
  /** A field skipped because the saved value exceeds its `maxlength` attribute (page-declared limit, never the secret's length). */
  tooLong?: { role: FieldRole; maxLength: number }
  /** A sign-in session's step in a frame: where the last field written shows in the frame's viewport, for its pill in the top page. */
  box?: Box
}

/** Broadcast to open extension pages (popup, menus) when the host's state changes. */
export interface StatusChanged {
  type: "db:status"
  status: Status
  /** What changed, when the host says (the vault's logins, say), not just that it answered. */
  change?: Change
}

/** To the popup: the identity or card fields tab `tabId`'s frames report changed (a card form a checkout just drew). */
export interface FormsChanged {
  type: "db:forms-changed"
  tabId: number
}

/**
 * Broadcast to open menus once the vault unlocked from menu `token` and
 * its site's logins are in hand (bg/unlock.ts): that menu loads again, in place.
 */
export interface MenuRefresh {
  type: "db:menu-refresh"
  token: string
}

export interface QueryReply {
  token?: string
  /** Rows the menu will show, so the frame can be sized before it loads. */
  rows: number
  /** True when deferred to an active corner offer (caller should not cache as empty). */
  deferred?: boolean
}

export type MenuLoadReply =
  | { kind: "passkey"; prompt: PasskeyPrompt }
  /** `passkeys`: for a sign-in waiting on a passkey pick (conditional mediation). */
  /** `continueAs`: the site signs in identifier first and has one login: say "Continue as …". */
  /** `signsIn`: the logins a pick here signs in with ("Offer to sign in", see Autofill.startAutomatic), not only fills. */
  /**
   * `icons`: with "Site icons in the fill menu" on, the site icons kept for
   * the logins' hosts (null: none kept), from the background, which alone
   * opens the icon store from here (see ui/icon-store.ts). Off, rows show no icon.
   * `reveal`: those hosts whose icon no menu has dithered in yet this browser session.
   */
  /** `teach`: the fields are ones the user asked to fill by hand, and a pick teaches Deadbolt the form (bg/recipes.ts). */
  /** `fillsOnly`: a corner offer for a sign-in framed in the page (bg/universal.ts): a pick fills that frame and submits nothing. */
  | { kind: "accounts"; site: string; accounts: Account[]; focused: FieldRole; passkeys?: MenuPasskey[]; continueAs?: boolean; universal?: boolean; fillsOnly?: boolean; signsIn?: string[]; icons?: Record<string, StoredIcon | null>; reveal?: string[]; teach?: boolean }
  | { kind: "generate"; site: string }
  /**
   * An identity or card field's menu: the identities or cards to pick from.
   * `into`: a card goes into a payment provider's frame too ("Stripe").
   * `verify`: the daemon asks for Touch ID before a card's number goes out.
   * `passphrase`: the browser-only vault, under Strict, asks for the passphrase first.
   */
  /** `fills`: for each identity, by ref, what of the section it has values for ("name", "email", "address"). */
  | { kind: "forms"; form: FormKind; site: string; identities: FormIdentity[]; cards: FormCard[]; into?: string; verify: boolean; passphrase?: boolean; fills?: Record<string, string[]> }
  /** A pill on a field a sign-in session's step just filled ("Password filled"). */
  | { kind: "notice"; label: string; title: string }
  /** `unlock`: the row unlocks from here ("Unlock Deadbolt", see bg/unlock.ts) rather than only saying it's locked. `site`: the corner offer's page, which its locked row names. */
  | { kind: "status"; status: Status; unlock?: boolean; universal?: boolean; site?: string }
  /**
   * The save offer's surface: what it may show. Never the password, a card's
   * number beyond its last four digits, or its code. `what`: a card or an
   * identity typed into a form, with `username` its label ("Visa •••• 4242").
   */
  | { kind: "offer"; site: string; username: string; update: boolean; what?: SaveWhat; changes?: string; change?: string; saveNew?: boolean; candidates?: Array<{ ref: string; label: string }>; providerOnly?: string }

/** The answer to "Unlock Deadbolt": `app` when Deadbolt's window came forward for the passphrase, rather than Touch ID. */
export type UnlockReply = { ok: true; app: boolean } | { ok: false; message: string }

/** `submitted`: the pick signed in (see Autofill.startAutomatic) and its form went on, beyond a fill. */
/** Progress of a multi-step automatic sign-in reported to the corner pill. */
export type FlowState = "step" | "done" | "stop" | "failed"

export type PickReply = { ok: true; submitted?: boolean; continues?: true; warning?: string } | { ok: false; message: string }

/** The answer to a "Sign in with …" pick: whether the site's button was found and is being pointed at. */
export type SignInReply = { ok: true; found: boolean; provider: string } | { ok: false; message: string }

export interface PopupReply {
  signsIn?: string[]
  documentId?: string
  origin?: string
  status: Status
  /** The tab's site, from the host; or why the tab gets no logins. */
  site?: string
  unfillable?: "scheme" | "insecure"
  /** The tab's page has no content script answering, and couldn't be given one: nothing fills there until it reloads. */
  unreachable?: true
  host?: string
  accounts: Account[]
  error?: string
  /** A save or update waiting for the user's answer, for this tab. */
  offer?: SaveOffer
  /** A passkey sign-in or registration waiting for the user, for this tab. */
  passkey?: PasskeyPrompt
  /** The tab's site, when the user said "Never for this site". */
  savingOff?: string
  /** The cards and identities the tab's page can take, when there are any. */
  forms?: PopupForms
}

/** Cards and identities for the popup, and what of them the tab's page shows fields for. */
export interface PopupForms {
  cards: FormCard[]
  identities: FormIdentity[]
  /** Touch ID is asked before a card's number or security code leaves the vault. */
  canVerify: boolean
  /** The page has card fields to fill; `into`: they're a payment provider's ("Stripe"), in its own frame. */
  cardFill?: { into?: string }
  /** The page has address or contact fields to fill. */
  identityFill?: boolean
  /** The page has a login form too. */
  loginForm?: boolean
}

/**
 * A card field's copy. The host puts it on the clipboard itself and says when
 * it clears it (`clearSecs`); one that can't hands `text` back for the popup
 * to copy.
 */
export type CopyReply = { ok: true; clearSecs?: number; text?: string } | { ok: false; message: string }

/**
 * Record, for the popup (see src/learn.ts): `off` can start, `blocked` is a
 * page no extension can script, `on` is recording, `done` has a recording
 * waiting for Download or Delete. `steps` counts what the timeline holds.
 */
export type Recording =
  | { state: "off" }
  | { state: "blocked"; message: string }
  | { state: "on"; host: string; startedAt: number; until: number; steps: number }
  | { state: "done"; host: string; session: string; steps: number }

export type LearnReply = { ok: true } | { ok: false; message: string }

/** `text`: the recording's log, as Settings downloads it (bg/learn-log.ts learnExport). */
export type RecordedReply = { ok: true; text?: string } | { ok: false; message: string }

/** "later" (Not now) also holds back the same login on this site for a day; "never" stops offers for the site. */
export type OfferChoice = "save" | "later" | "never" | "new"

/** What a form save offer keeps: a card, an identity with an address, or one with only contact details. */
export type SaveWhat = "signin" | "card" | "address" | "details"

export interface SaveOffer {
  /** Made for each offer; the popup answers by it. */
  id: string
  site: string
  /** The login's username; for a card or an identity, its label ("Visa •••• 4242", "1 Main St, Springfield"). */
  username: string
  update: boolean
  /** A card or identity typed into a form, rather than a login. */
  what?: SaveWhat
  /** An identity's update: what of it changes, in words ("phone", "email and phone"). */
  changes?: string
  /** A card's update: the change ("Expires 08/28 → 09/30"). */
  change?: string
  /** An update that may be saved as a new item instead ("Save as new"). */
  saveNew?: boolean
  /** Candidate provider accounts when saving an SSO sign-in with 2+ saved provider logins. */
  candidates?: Array<{ ref: string; label: string }>
  /** Label for the provider-only (unlinked) option alongside `accounts`, e.g. "Apple only". */
  providerOnly?: string
}

/** `gone`: the offer answered isn't the one waiting anymore. */
export type ChooseReply = { ok: true; message: string } | { ok: false; message: string; gone?: boolean }

/** A passkey a waiting autofill sign-in can use, as the inline menu shows it. */
export interface MenuPasskey {
  ref: string
  vault: string
  username?: string
}

/** The background's answer to the page's hook. `credential` holds base64url fields. */
export type HookReply = { credential: Record<string, string> } | { fallback: true; later?: true } | { error: { name: string; message: string } }

/**
 * What the popup asks about a page's passkey call. `verify`: Deadbolt asks
 * for Touch ID before it signs. `passphrase`: this Mac has no Touch ID to
 * offer, so the popup asks for the vault's passphrase and, on a wrong one,
 * keeps asking in place: the page's own call never fails for a typo.
 */
export type PasskeyPrompt = {
  id: string
  rpId: string
  verify: boolean
  passphrase?: boolean
} & (
  | { kind: "get"; passkeys: Array<{ ref: string; vault: string; username?: string; created?: string }> }
  /** `registered`: the site already has one of its excluded passkeys in Deadbolt. */
  | { kind: "create"; username: string; registered: boolean }
)

/**
 * `fallback`: the browser's own passkey flow, such as a phone or security
 * key. `passphrase`: the vault's, when the prompt asked for it; it goes to
 * the daemon and is kept nowhere else.
 */
export type PasskeyChoice =
  | { action: "use"; ref: string; passphrase?: string }
  | { action: "save"; passphrase?: string }
  | { action: "fallback" }
  | { action: "cancel" }

/**
 * The popup's answer to a passkey prompt. `ok`: taken (a passphrase was
 * right, or the call goes on as before). `retry`: the passphrase was wrong
 * or is being backed off, so the prompt stays up and `message` says why.
 */
export type PasskeyReply = { ok: true } | { ok: false; retry?: true; message?: string }
