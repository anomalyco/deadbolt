// Generated from crates/proto (deadbolt-proto) by `bun run gen:proto`. Do not
// edit: change the Rust types and regenerate. CI fails when this file is stale.
//
// The messages between the extension and `deadbolt browser-host`, as
// specified in docs/autofill.md. The browser does the framing (a native-endian
// u32 length, then UTF-8 JSON); this file is the JSON. extension/src/protocol.ts
// adds the TypeScript-only helpers and the checks on what the host sends.

export const NATIVE_HOST = "anomaly.deadbolt.browser"
export const PROTOCOL = 6

/** What a host can say it does, in `hello`. A feature is offered only when the host names it. */
export const CAPABILITIES = ["list", "fill", "check", "save", "generate", "passkeys", "learn", "learn-files", "forms", "save-form", "unlock-prompt", "open-app", "site-recipe", "card-copy", "agent-login"] as const
export type Capability = (typeof CAPABILITIES)[number]

/** An identity's fields a form may ask for, named after the HTML autocomplete tokens (`city` is `address-level2`, `region` `address-level1`). */
export const IDENTITY_FIELDS = ["honorific", "given-name", "additional-name", "family-name", "nickname", "organization", "job-title", "email", "phone", "address-line1", "address-line2", "address-line3", "city", "region", "postal-code", "country", "birthday"] as const
/** A card's fields a form may ask for. `number` and `cvv` raise Touch ID in the daemon when it's on; `expiry` is `YYYY-MM`. */
export const CARD_FIELDS = ["cardholder", "number", "expiry", "cvv", "brand"] as const
export type IdentityField = (typeof IDENTITY_FIELDS)[number]
export type CardField = (typeof CARD_FIELDS)[number]
export type FormField = IdentityField | CardField

export const DIAG_EVENTS = ["fill_refused", "fill_failed", "fill_ok", "set_password_refused", "set_password_ok", "pick_refused", "generate_failed", "generate_keep_failed", "generate_kept", "save_captured", "save_page", "save_settled", "save_judged", "save_offered", "save_dropped", "save_ok", "save_failed", "menu_failed", "host_disconnected", "content_error", "bg_error"] as const

export type DiagEvent =
  | "fill_refused"
  | "fill_failed"
  | "fill_ok"
  | "set_password_refused"
  | "set_password_ok"
  | "pick_refused"
  | "generate_failed"
  | "generate_keep_failed"
  | "generate_kept"
  | "save_captured"
  | "save_page"
  | "save_settled"
  | "save_judged"
  | "save_offered"
  | "save_dropped"
  | "save_ok"
  | "save_failed"
  | "menu_failed"
  | "host_disconnected"
  | "content_error"
  | "bg_error"

export const DIAG_SURFACES = ["inline", "popup", "corner", "agent", "save", "content", "bg"] as const

export type DiagSurface = "inline" | "popup" | "corner" | "agent" | "save" | "content" | "bg"

export const DIAG_REASONS = ["ok", "no_form", "no_matching_tab", "tab_not_visible", "ambiguous_form", "busy", "page_changed", "empty_fill", "no_fields", "too_long", "obscured", "settling", "pattern_mismatch", "provider_only", "new_password_required", "postback", "form_still_visible", "timeout", "disconnected", "already_saved", "no_username", "no_match", "blocked_site", "held_back", "edited", "provisional", "generated", "submitted", "username_step", "superseded", "navigated", "pending", "undecided", "confirmed", "likely", "reset", "later", "never", "worker_error", "type_error", "range_error", "syntax_error", "reference_error", "rejection", "forbidden", "locked", "not_found", "domain_mismatch", "bad_request", "rate_limited", "exists", "cancelled", "weak", "wrong_passphrase", "not_enrolled", "failed", "delivered_code", "app_push", "passkey", "denied", "expired", "no_tab", "tab_hidden", "ambiguous_tab", "already_signed_in", "extension_asleep_reload_tab", "origin_mismatch", "not_sign_in", "no_login", "ambiguous_login", "sign_in_off"] as const

export type DiagReason =
  | "ok"
  | "no_form"
  | "no_matching_tab"
  | "tab_not_visible"
  | "ambiguous_form"
  | "busy"
  | "page_changed"
  | "empty_fill"
  | "no_fields"
  | "too_long"
  | "obscured"
  | "settling"
  | "pattern_mismatch"
  | "provider_only"
  | "new_password_required"
  | "postback"
  | "form_still_visible"
  | "timeout"
  | "disconnected"
  | "already_saved"
  | "no_username"
  | "no_match"
  | "blocked_site"
  | "held_back"
  | "edited"
  | "provisional"
  | "generated"
  | "submitted"
  | "username_step"
  | "superseded"
  | "navigated"
  | "pending"
  | "undecided"
  | "confirmed"
  | "likely"
  | "reset"
  | "later"
  | "never"
  | "worker_error"
  | "type_error"
  | "range_error"
  | "syntax_error"
  | "reference_error"
  | "rejection"
  | "forbidden"
  | "locked"
  | "not_found"
  | "domain_mismatch"
  | "bad_request"
  | "rate_limited"
  | "exists"
  | "cancelled"
  | "weak"
  | "wrong_passphrase"
  | "not_enrolled"
  | "failed"
  | "delivered_code"
  | "app_push"
  | "passkey"
  | "denied"
  | "expired"
  | "no_tab"
  | "tab_hidden"
  | "ambiguous_tab"
  | "already_signed_in"
  | "extension_asleep_reload_tab"
  | "origin_mismatch"
  | "not_sign_in"
  | "no_login"
  | "ambiguous_login"
  | "sign_in_off"

export const DIAG_KINDS = ["login", "signup", "change-password", "reset", "mfa", "none"] as const

export type DiagKind = "login" | "signup" | "change-password" | "reset" | "mfa" | "none"

export const DIAG_ROLES = ["username", "email", "phone", "password", "new-password", "otp", "captcha"] as const

export type DiagRole = "username" | "email" | "phone" | "password" | "new-password" | "otp" | "captcha"

export type Diagnostic = {
  event: DiagEvent
  surface: DiagSurface
  reason: DiagReason
  origin?: string
  path_hint?: string
  kind?: DiagKind
  roles: DiagRole[]
  line?: number
}

export type Notice = {
  type: "diag"
  data: Diagnostic
}

/**
 * A secret on the wire: wiped on drop; Debug leaves it out. A newtype, so
 * its JSON is the string itself.
 */
export type Secret = string

/** A value autofill can ask for. */
export type Want = "username" | "password" | "totp"

/** How a login typed into a page compares with the saved ones. */
export type CheckStatus = "new" | "update" | "same"

/** What a site asks of user verification in a passkey ceremony. */
export type UserVerification = "required" | "preferred" | "discouraged"

/** The kinds of item forms fill from. */
export type FormKind = "identity" | "card"

/** Whether the host can serve requests now, in `hello`. */
export type HostStatus = "ready" | "locked" | "not-set-up" | "unavailable"

/** What the host pushes about the daemon, in `changed`. */
export type Change = "locked" | "unlocked" | "items" | "stopped" | "started"

/** Why a request was refused, in `error`. */
export type ErrorCode =
  | "forbidden"
  | "locked"
  | "not_found"
  | "domain_mismatch"
  | "bad_request"
  | "rate_limited"
  | "exists"
  | "cancelled"
  | "weak"
  | "wrong_passphrase"
  | "not_enrolled"
  | "failed"

/**
 * A "Sign in with Google" login: the provider and, if the login it signs
 * in with is in one of the user's vaults, that login's username, else its
 * title. Never any other value of that login.
 */
export type SignIn = {
  /**
   * The provider's id (`google`, see
   * `SIGN_IN_PROVIDERS`) or, for one
   * this version doesn't know, its name as given.
   */
  provider: string
  account?: string
}

/**
 * What a page says about its new-password fields: their `passwordrules`
 * (the confirm field's too, when it differs), length limits, the characters
 * their `pattern`s take, and the character sets those patterns' lookaheads
 * require one of each of.
 */
export type FieldRules = {
  rules?: string
  confirmRules?: string
  minLength?: number
  maxLength?: number
  allowed?: string
  required?: string[]
}

/**
 * A save's provider link: the provider's id, and optionally the login (a
 * ref) it signs in with. When `account` is absent, the login records the
 * sign-in provider alone (`sign-in-with`).
 */
export type EntrySignIn = {
  provider: string
  account?: string
}

/**
 * A login to save: a password, typed or `generated`, or a provider link
 * (`signIn`) in its place.
 */
export type Entry = {
  title: string
  url: string
  username?: string
  password?: Secret
  generated?: string
  /** In place of a password: a login that signs in with a provider login. */
  signIn?: EntrySignIn
}

/**
 * What of a card can be copied. Its number and security code verify the
 * user first, as filling them does.
 */
export type CardCopyField = "number" | "expiry" | "cvv"

/** One field of the card `ref` names, to copy (`copy-card`). */
export type CopyCard = {
  origin: string
  ref: string
  field: CardCopyField
}

/** The passkeys saved for the page's relying party. */
export type PasskeyList = {
  origin: string
  rpId?: string
}

/** The account a registration is for, as the page names it. */
export type PasskeyUser = {
  id: string
  name: string
  displayName?: string
}

export type PasskeyCreate = {
  origin: string
  rpId?: string
  challenge: string
  user: PasskeyUser
  /** Credential ids already registered, which must not be registered again. */
  exclude: string[]
  userVerification: UserVerification
  /**
   * The vault passphrase, when the daemon can't verify with Touch ID
   * (`canVerifyPassphrase` on its `passkeys` reply).
   */
  passphrase?: Secret
}

export type PasskeyGet = {
  origin: string
  rpId?: string
  ref: string
  challenge: string
  userVerification: UserVerification
  /** The vault passphrase, as for `PasskeyCreate`. */
  passphrase?: Secret
}

export type PasskeyCancel = {
  /** The id of the `passkey-create` or `passkey-get` to stop. */
  request: number
}

/** Advisory WebAuthn L3 credential reconciliation. No response reveals matches. */
export type CredentialSignal =
  | {
      kind: "unknown"
      rpId: string
      credentialId: string
    }
  | {
      kind: "accepted"
      rpId: string
      userId: string
      allAcceptedCredentialIds: string[]
    }
  | {
      kind: "details"
      rpId: string
      userId: string
      name: string
      displayName: string
    }

/** Where a browser sign-in stands, as its caller hears it. */
export type FillState =
  | "pending"
  | "filled"
  | "saved"
  | "filled_and_saved"
  | "submitted"
  | "signed_in"
  | "needs_2fa"
  | "captcha"
  | "refused"

/** Why a sign-in needs more, or was refused. */
export type FillReason =
  | "delivered_code"
  | "app_push"
  | "passkey"
  | "denied"
  | "expired"
  | "no_form"
  | "no_tab"
  | "tab_hidden"
  | "ambiguous_tab"
  | "already_signed_in"
  | "extension_asleep_reload_tab"
  | "origin_mismatch"
  | "locked"
  | "not_sign_in"
  | "no_login"
  | "ambiguous_login"
  | "sign_in_off"
  | "failed"

/** What a candidate tab shows. */
export type CandidateState = "ready" | "hidden" | "signed_in" | "no_sign_in" | "sign_in_off"

/** One tab whose top page is on the origin a preflight named. */
export type LoginCandidate = {
  tab: number
  /** The top document's id, which `go` must find still there. */
  document: string
  state: CandidateState
}

/** A browser's answer about one sign-in. */
export type LoginReport =
  | {
      kind: "candidates"
      conn: number
      candidates: LoginCandidate[]
      truncated?: boolean
    }
  | {
      kind: "password-ready"
      field: FieldRules | null
    }
  | {
      kind: "status"
      state: FillState
      reason?: FillReason | null
    }

/**
 * What the daemon tells a browser watcher (`browser-watch`) about an agent
 * sign-in.
 */
export type BrowserLogin =
  | {
      step: "preflight"
      request: string
      origin: string
      conn: number
    }
  | {
      step: "password-probe"
      request: string
      origin: string
      conn: number
    }
  | {
      step: "password-prepare"
      request: string
      origin: string
      tab: number
      document: string
      username: string
      create: boolean
    }
  | {
      step: "password-fill"
      request: string
      origin: string
      tab: number
      document: string
      password: Secret
    }
  | {
      step: "focus"
      request: string
      origin: string
      tab: number
      document: string
    }
  | {
      step: "go"
      request: string
      origin: string
      login: string
      tab: number
      document: string
    }
  | {
      step: "cancel"
      request: string
    }

/** A message from the extension, after its `id`. */
export type RequestBody =
  | {
      type: "hello"
      profile?: Secret
    }
  | {
      type: "list"
      origin: string
    }
  | {
      type: "fill"
      origin: string
      ref: string
      want: Want[]
    }
  | {
      type: "generate"
      origin: string
      rules?: string
      minLength?: number
      maxLength?: number
      allowed?: string
    }
  | {
      type: "generate-check"
      origin: string
      rules?: string
      minLength?: number
      maxLength?: number
      allowed?: string
    }
  | {
      type: "generate-keep"
      origin: string
      generated: string
    }
  | {
      type: "generate-drop"
      origin: string
      generated: string
    }
  | {
      type: "check"
      origin: string
      username?: string
      password?: Secret
      generated?: string
    }
  | {
      type: "save"
      origin: string
      entry: Entry
      ref?: string
    }
  | {
      type: "forms"
      origin: string
      kinds: FormKind[]
    }
  | {
      type: "fill-form"
      origin: string
      ref: string
      fields: FormField[]
    }
  | {
      type: "save-form"
      origin: string
      kind: FormKind
      ref?: string
      fields: Partial<Record<FormField, string>>
    }
  | { type: "copy-card" } & CopyCard
  | { type: "passkey-list" } & PasskeyList
  | { type: "passkey-create" } & PasskeyCreate
  | { type: "passkey-get" } & PasskeyGet
  | { type: "passkey-cancel" } & PasskeyCancel
  | {
      type: "passkey-signal"
      origin: string
      signal: CredentialSignal
    }
  | {
      type: "learn"
      session: string
      line: Record<string, unknown>
    }
  | {
      type: "learn-read"
      session: string
      offset?: number
    }
  | {
      type: "learn-delete"
      session: string
    }
  | { type: "unlock-prompt" }
  | { type: "open-app" }
  | {
      type: "save-recipe"
      origin: string
      ref: string
      recipe?: string
    }
  | {
      type: "note-used"
      origin: string
      ref: string
    }
  | {
      type: "login-report"
      request: string
      report: LoginReport
    }

/** A login saved for the site, without values. */
export type Account = {
  ref: string
  vault: string
  title: string
  username?: string
  hasPassword: boolean
  hasTotp: boolean
  urls: string[]
  /**
   * A "Sign in with Google" login: the provider (a known id such as
   * `google`, or a name), and the linked account's username or title.
   */
  signIn?: SignIn
  /**
   * The form the user taught it for this exact origin (`save-recipe`), as
   * JSON: where its fields are, never a value. Only on the page's own
   * site's logins.
   */
  recipe?: string
}

/** What a fill asked for and the login has. */
export type SiteValues = {
  username?: string
  password?: Secret
  totp?: Secret
}

/** An identity a form can be filled from: no values, only which fields it has. */
export type FormIdentity = {
  ref: string
  vault: string
  title: string
  /** "Alex Mercer · 123 Main St, Brooklyn"; may be empty. */
  summary: string
  fields: IdentityField[]
}

/** A card a form can be filled from: never its number or code. */
export type FormCard = {
  ref: string
  vault: string
  title: string
  brand?: string
  last4: string
  /** `YYYY-MM`. */
  expiry?: string
  cardholder?: string
  /** The ref of the identity whose address is its billing address. */
  billing?: string
  fields: CardField[]
}

/** A passkey saved for the relying party; never its private key. */
export type Passkey = {
  ref: string
  vault: string
  credentialId: string
  username?: string
  /** `YYYY-MM-DD`. */
  created?: string
}

/** The `passkeys` reply. */
export type Passkeys = {
  rpId: string
  canVerify: boolean
  /**
   * Whether a ceremony could verify the user with the vault passphrase
   * instead: this Mac has no Touch ID to offer.
   */
  canVerifyPassphrase?: boolean
  passkeys: Passkey[]
}

/** The `passkey-created` reply. */
export type PasskeyCreated = {
  ref: string
  credentialId: string
  clientDataJSON: string
  attestationObject: string
  authenticatorData: string
  publicKey: string
  verified: boolean
}

/** The `passkey-assertion` reply. */
export type PasskeyAssertion = {
  credentialId: string
  clientDataJSON: string
  authenticatorData: string
  signature: string
  userHandle: string
  verified: boolean
}

/**
 * What the host sends: the answer to a request, or (`changed`) a change
 * it pushes on its own.
 */
export type Body =
  | { type: "passkey-signal" }
  | {
      type: "hello"
      protocol: number
      version: string
      status: HostStatus
      detail?: string
      /** What this host does (`CAPABILITIES`). */
      capabilities: Capability[]
      /** Locked, and Touch ID can unlock it now (`unlock-prompt` asks for it). */
      touchIdReady?: boolean
      /**
       * With `locked`: Deadbolt is unlocked, but this browser profile
       * isn't enrolled yet, so it gets no vault data. `unlock-prompt`
       * asks the person to connect it (Touch ID when `touchIdReady`,
       * else Deadbolt's approval card).
       */
      enroll?: boolean
      /**
       * The version of the unpacked extension `deadbolt update` keeps
       * current, from the manifest of a directory registered with
       * `deadbolt browser install --extension-dir`. Left out when none is
       * registered or its manifest can't be read. An unpacked copy that
       * isn't this version reloads itself to load what Deadbolt put there;
       * a Chrome Web Store install ignores it.
       */
      extensionVersion?: string
    }
  | {
      type: "list"
      /** The site the origin belongs to, as the logins are saved for. */
      site: string
      accounts: Account[]
    }
  | {
      type: "fill"
      username?: string
      password?: Secret
      totp?: Secret
    }
  | {
      type: "generate"
      password: Secret
      /** Names it in `check` and `save`. */
      generated: string
    }
  | { type: "generate-check" }
  | { type: "generate-keep" }
  | { type: "generate-drop" }
  | {
      type: "check"
      status: CheckStatus
      /** The refs of the saved logins with that username. */
      matches: string[]
    }
  | {
      type: "save"
      ref: string
      created: boolean
    }
  | {
      type: "error"
      code: ErrorCode
      message: string
    }
  | {
      type: "login"
      login: BrowserLogin
    }
  | { type: "login-report" }
  | {
      type: "changed"
      change: Change
      /** On `locked`: Touch ID can unlock it now, as hello's says. */
      touchIdReady?: boolean
    }
  | {
      type: "forms"
      identities: FormIdentity[]
      cards: FormCard[]
      /** Whether filling a card's number or code now raises Touch ID. */
      canVerify: boolean
    }
  | {
      type: "fill-form"
      /** Only the fields asked for that the item has. */
      values: Partial<Record<FormField, string>>
      /** Whether Touch ID verified the user for this fill. */
      verified: boolean
    }
  | {
      type: "save-form"
      ref: string
      created: boolean
    }
  | {
      type: "copied-card"
      /** Whether Touch ID verified the user for this copy. */
      verified: boolean
      /**
       * How long until the host clears it, unless something else was
       * copied meanwhile.
       */
      clearSecs: number
    }
  | { type: "passkeys" } & Passkeys
  | { type: "passkey-created" } & PasskeyCreated
  | { type: "passkey-assertion" } & PasskeyAssertion
  | {
      type: "passkey-cancelled"
      found: boolean
    }
  | { type: "learned" }
  | {
      type: "learn-text"
      text: string
      /** Where the rest of the log starts, or null at its end. */
      next: number | null
    }
  | {
      type: "learn-deleted"
      found: boolean
    }
  | {
      type: "unlock-prompt"
      app: boolean
    }
  | { type: "open-app" }
  | { type: "save-recipe" }
  | { type: "note-used" }
