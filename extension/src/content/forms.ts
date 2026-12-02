// Identity and payment field detection: names, email, phone, postal
// addresses, birthdays and cards, grouped into sections (a shipping address,
// a billing address, a card). Login detection (detect.ts) is separate and
// unchanged; on a field both could claim (an email box), a login form wins.
//
// A field's role comes from its autocomplete token first (the HTML spec's
// names, which are the roles' names here), then from its labels and
// placeholder, then from its id and name, in a few languages, then from its
// shape: inputmode, maxlength, and a <select>'s options (countries, regions,
// months, years). Text is matched in memory only; nothing here leaves the page.

import { FORM_ROLES, formKindOf, type FormRole } from "../messages"
import { paymentProvider } from "../payments"
import type { FormKind } from "../protocol"
import { formOf, graphOf, type FormControl, type FormGraph, type ScanSource } from "./graph"
import { openRoots } from "./shadow"

export interface FormField {
  el: FormControl
  role: FormRole
  kind: FormKind
  /** The section the field belongs to (see sectionsOf): a pick fills every field of its section. */
  section: string
  /** On each box of a card number split into several boxes: how many boxes. */
  split?: number
  /** Where the field was when the page was scanned: its form, and the node it's a child of. */
  form: HTMLFormElement | null
  parent: Node | null
}

/** The field is still where it was scanned. */
export const formFieldInPlace = (f: FormField) =>
  f.el.isConnected && formOf(f.el) === f.form && f.el.parentNode === f.parent

const SKIP_TYPES = new Set(["hidden", "submit", "button", "image", "reset", "checkbox", "radio", "file", "range", "color", "password", "search", "time", "week", "datetime-local", "url"])
/** Section modifiers that can come before the field name in an autocomplete attribute. */
const MODIFIER = /^(section-.+|shipping|billing|home|work|mobile|fax|pager)$/
const LOGIN_TOKENS = new Set(["username", "current-password", "new-password", "one-time-code", "webauthn"])
/** Tokens that name a role here, beyond the roles' own names. */
const TOKEN_ALIAS: Record<string, FormRole> = {
  "country-name": "country",
  "tel-local": "tel-national",
  "honorific-suffix": "honorific-prefix",
  "cc-additional-name": "cc-name",
  "cc-exp-year": "cc-exp-year",
}
const KNOWN = new Set<string>(FORM_ROLES)

/** Lowercase, accent-free text with only letters, digits and slashes, single spaced. */
export function plain(text: string): string {
  return ` ${text
    .replace(/([a-z])([A-Z])/g, "$1 $2")
    .toLowerCase()
    .normalize("NFKD")
    .replace(/\p{M}/gu, "")
    .replace(/[^\p{L}\p{N}/]+/gu, " ")
    .trim()} `
}

// ---- Text clues --------------------------------------------------------------

/**
 * Whole words for Latin and Cyrillic text; CJK, which runs words together,
 * matches anywhere. The patterns below are written `\b(…)\b` for reading.
 */
const w = (r: RegExp, flags = "u") =>
  new RegExp(r.source.replace(/^\\b\(/, "(?<![\\p{Script=Latin}\\p{Script=Cyrillic}\\p{N}])(?:").replace(/\)\\b$/, ")(?![\\p{Script=Latin}\\p{Script=Cyrillic}\\p{N}])"), flags)

/** Never a card or an address: coupons, gift cards, searches and the like, and how long somebody has been at an address. */
const NOT_A_FORM_FIELD = w(/\b(gift ?card|coupon|promo|voucher|discount|search|captcha|loyalty|referral|quantity|qty|comment|message|subject|newsletter|subscribe|years? at|months? at|time at|how long)\b/)
const CARD_CONTEXT = w(/\b(card|credit|debit|cc|kreditkarte|tarjeta|carte|carta|cartao|kaart|カード|卡)\b/)

/** In order: the first that matches wins, so narrower roles come before the ones they'd be mistaken for. */
const CLUES: Array<[FormRole, RegExp]> = ([
  ["cc-csc", /\b(cvc2?|cvv2?|cvn|csc|cid|security code|card verification|verification (number|value)|codigo de seguridad|code de securite|cryptogramme|prufnummer|kartenprufnummer|sicherheitscode|codice di sicurezza|beveiligingscode|セキュリティコード|安全码)\b/],
  ["cc-number", /\b(card ?(number|no|num|nr)|cc ?(num|number|no)|ccnumber|cardnumber|credit card|debit card|numero de (la )?tarjeta|numero de carte|kartennummer|numero (della )?carta|kaartnummer|numero do cartao|カード番号|卡号|номер карты)\b/],
  ["cc-exp", /\b(mm ?\/? ?(yyyy|yy|aaaa|aa|jjjj|jj))\b/],
  ["cc-exp-month", /\b((exp|expiry|expiration|expires|valid|ablauf|venc\w*|caduc\w*|scad\w*)\s*(\w+\s+)?(month|mm|mois|monat|mes|mese)|(month|mm|mois|monat|mes)\s*(of\s+)?(exp\w*)|cc ?exp ?month|cc ?month|exp ?mm)\b/],
  ["cc-exp-year", /\b((exp|expiry|expiration|expires|valid|ablauf|venc\w*|caduc\w*|scad\w*)\s*(\w+\s+)?(year|yy|yyyy|annee|jahr|ano|anno)|(year|yy|yyyy)\s*(of\s+)?(exp\w*)|cc ?exp ?year|cc ?year|exp ?yy(yy)?)\b/],
  ["cc-exp", /\b(exp(iry|iration|ires)?( date)?|valid (thru|through|until)|mm ?\/? ?(yy|yyyy|aa|jj)|ablaufdatum|gultig bis|fecha de (vencimiento|caducidad)|date d expiration|scadenza|vervaldatum|有効期限|有效期)\b/],
  ["cc-name", /\b(name on (the )?card|card ?holder|cardholder|holder name|(card|cc) ?name|nom (du|sur la) (titulaire|carte)|titulaire|karteninhaber|titular( de la tarjeta)?|intestatario|kaarthouder|カード名義)\b/],
  ["cc-type", /\b(card ?type|card ?brand|cc ?type|kartentyp|tipo de tarjeta)\b/],
  ["email", /\b(e ?mail|courriel|correo|メール|邮箱|почта)\b/],
  ["tel-country-code", /\b(country code|calling code|dial(ing)? code|phone code|indicatif|landesvorwahl|prefijo)\b/],
  ["tel", /\b(phone|mobile|tel|telephone|telefon|telefono|telefone|telefoon|handy|cell|portable|携帯|電話|电话|手机|телефон)\b/],
  ["organization-title", /\b(job ?title|position|organization title|berufsbezeichnung|cargo|poste|funzione)\b/],
  ["organization", /\b(company|organi[sz]ation|business name|firma|unternehmen|empresa|societe|entreprise|azienda|bedrijf|会社|公司)\b/],
  ["additional-name", /\b(middle ?name|middle initial|middle|second name|zweiter vorname)\b/],
  ["given-name", /\b(first ?name|given ?name|forename|fname|first|vorname|prenom|nombre(?! (de usuario|completo))|nome(?! (completo|utente))|voornaam|primeiro nome|имя)\b/],
  ["family-name", /\b(last ?name|surname|family ?name|lname|last|nachname|familienname|nom de famille|nom(?! complet)|apellidos?|cognome|achternaam|sobrenome|фамилия)\b/],
  ["honorific-prefix", /\b(salutation|honorific|anrede|civilite|tratamiento|prefix)\b/],
  ["address-line3", /\b(address ?(line)? ?3|address3|addr3|street3)\b/],
  // A second street line by its number, by what it holds (a unit), or by how forms word it: "Address continued", "Additional address", "c/o".
  ["address-line2", /\b(address ?(line)? ?(2|two)|address2|addr ?2|street ?(address ?)?(2|two)|line ?(2|two)|second ?(address ?|street ?)?line|(address|addr|street|line) ?(continued|continuation|contd?)|(additional|secondary|extra) (street ?)?address|care of|c ?\/ ?o|apt|apartment|suite|unit|flat|floor|building|adresszusatz|complemento|complement( d adresse)?|piso)\b/],
  ["address-line1", /\b(address ?(line)? ?1|address1|addr1|street1|street( address)?|address|strasse|stra[sß]e und hausnummer|calle|rue|straat|direccion|adresse|indirizzo|endereco|住所|地址|адрес)\b/],
  ["postal-code", /\b(zip( ?code)?|postal( ?code)?|post ?code|postcode|plz|postleitzahl|codigo postal|code postal|cep|cap|郵便番号|邮编|индекс)\b/],
  ["address-level2", /\b(city|town|suburb|locality|ort|stadt|ciudad|ville|citta|localidad|cidade|plaats|市区町村|城市|город)\b/],
  ["address-level1", /\b(state|province|region|county|prov|bundesland|estado|provincia|departement|都道府県|省|область)\b/],
  ["country", /\b(country|nation|land|pais|pays|paese|国|страна)\b/],
  // After every role whose label ends in "name" (street, city, state, country, company…), and never for those.
  ["name", /\b(full ?name|your name|(?<!(street|city|town|country|state|province|region|company|business|user|account|card|display|screen|nick|middle|first|last|family|given) )name|nombre completo|nom complet|vollstandiger name|nome completo|お名前|氏名|姓名)\b/],
  ["bday", /\b(birth|birthday|birthdate|dob|date of birth|geburts\w*|nacimiento|naissance|nascita|geboortedatum|生年月日|出生)\b/],
] as Array<[FormRole, RegExp]>).map(([role, re]) => [role, w(re)])

/** A whole date's format in one box: mm/dd/yyyy, dd mm yyyy, yyyy mm dd (plain() turns . and - into spaces). */
const FULL_DATE = /(^|[^a-z])(mm|dd|jj|tt|yyyy|aaaa|jjjj)[/ ](mm|dd|jj|tt)[/ ](yyyy|yy|aaaa|aa|jjjj|jj|dd|tt)([^a-z]|$)/
const DAY = w(/\b(day|dd|tag|dia|jour|giorno)\b/)
const MONTH = w(/\b(month|mm|monat|mes|mois|mese)\b/)
const YEAR = w(/\b(year|yyyy|yy|jahr|ano|annee|anno)\b/)
/** Logins' own words: a field that says these isn't a name or address. */
const LOGIN_WORDS = w(/\b(user ?name|login|password|passwort|account|benutzername)\b/)

/** The part of a birth date a field's text names: the whole date in one box, or its day, month or year. */
const bdayPart = (text: string): FormRole | null => (FULL_DATE.test(text) ? "bday" : DAY.test(text) ? "bday-day" : MONTH.test(text) ? "bday-month" : YEAR.test(text) ? "bday-year" : null)

/** The role text names, if any: a label first, then the id and name. */
function fromText(display: string, code: string): FormRole | null {
  for (const text of [display, code]) {
    if (NOT_A_FORM_FIELD.test(text)) return null
    if (!text.trim() || LOGIN_WORDS.test(text)) continue
    for (const [role, re] of CLUES) {
      if (!re.test(text)) continue
      // "Name" next to "card" is the cardholder; plain "card" words never make an address.
      if (role === "name" && CARD_CONTEXT.test(text)) return "cc-name"
      if (role === "bday") return bdayPart(text) ?? "bday"
      return role
    }
  }
  return null
}

function autocompleteRole(el: FormControl): FormRole | "login" | null {
  const tokens = (el.getAttribute("autocomplete") || "").toLowerCase().split(/\s+/).filter(Boolean)
  const name = tokens.filter((t) => !MODIFIER.test(t)).pop()
  if (!name) return null
  if (LOGIN_TOKENS.has(name)) return "login"
  const role = TOKEN_ALIAS[name] ?? name
  return KNOWN.has(role) ? (role as FormRole) : null
}

/** "shipping" or "billing" from the autocomplete attribute's own section words. */
function tokenSection(el: FormControl): string {
  const tokens = (el.getAttribute("autocomplete") || "").toLowerCase().split(/\s+/)
  return tokens.find((t) => t === "shipping" || t === "billing") ?? tokens.find((t) => t.startsWith("section-")) ?? ""
}

// ---- Shape clues ---------------------------------------------------------------

const MONTH_NAMES = /^(jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec|janv|fevr|mars|avr|mai|juin|juil|aout|sept|okt|dez|ene|abr|ago|dic|gen|mag|giu|lug|set|ott)/
const COUNTRY_WORDS = /^(united states|canada|united kingdom|germany|deutschland|france|spain|espana|italy|italia|japan|australia|mexico|netherlands|brazil|brasil|india|china|sweden|switzerland|ireland)$/
const US_STATE_WORDS = /^(alabama|alaska|arizona|california|colorado|florida|georgia|new york|texas|washington|ohio|oregon|ontario|quebec|british columbia|new south wales|victoria|queensland)$/
/** A card brand as a select's option names it, and the two-letter codes airlines and booking engines use for the commonest four. */
const CARD_BRAND_WORDS = /^(visa|master ?card|amex|american express|discover( network)?|diners( club)?|jcb|union ?pay)$/
const CARD_BRAND_CODES = new Set(["vi", "mc", "ax", "ds"])

/** What a select's options are, if they say: card brands, months, days, years (past or future), countries or regions. */
export function optionsKind(el: HTMLSelectElement): "card-brand" | "month" | "day" | "past-year" | "future-year" | "country" | "region" | null {
  const opts = Array.from(el.options)
    .map((o) => ({ value: o.value.trim().toLowerCase(), text: plain(o.text).trim() }))
    .filter((o) => o.value || o.text)
  // A short list with two brands by name, or three by code ("VI", "MC", "AX").
  if (opts.length >= 2 && opts.length <= 12) {
    const named = opts.filter((o) => CARD_BRAND_WORDS.test(o.text) || CARD_BRAND_WORDS.test(o.value)).length
    const coded = opts.filter((o) => CARD_BRAND_CODES.has(o.value) || CARD_BRAND_CODES.has(o.text)).length
    if (named >= 2 || coded >= 3) return "card-brand"
  }
  const numbers = opts.map((o) => Number(o.value || o.text)).filter((n) => Number.isInteger(n))
  const year = new Date().getFullYear()
  if (opts.length >= 12 && opts.length <= 14 && opts.filter((o) => MONTH_NAMES.test(o.text)).length >= 10) return "month"
  if (numbers.length >= 12 && numbers.length <= 13 && numbers.every((n) => n >= 0 && n <= 12)) return "month"
  if (numbers.length >= 28 && numbers.length <= 32 && numbers.every((n) => n >= 0 && n <= 31)) return "day"
  const years = numbers.filter((n) => n >= 1900 && n <= year + 30)
  if (years.length >= 5 && years.length >= numbers.length - 1) return years.filter((y) => y >= year).length > years.length / 2 ? "future-year" : "past-year"
  const twoDigit = numbers.filter((n) => n >= year % 100 && n <= (year % 100) + 25)
  if (twoDigit.length >= 5 && twoDigit.length === numbers.length && opts.every((o) => /^\d{2}$/.test(o.value || o.text))) return "future-year"
  if (opts.length >= 20 && opts.filter((o) => COUNTRY_WORDS.test(o.text)).length >= 3) return "country"
  if (opts.length >= 10 && opts.filter((o) => US_STATE_WORDS.test(o.text)).length >= 3) return "region"
  return null
}

/** The role a select's options give it (what optionsKind made of them), in a card section or not. */
function roleFromOptions(kind: ReturnType<typeof optionsKind> | undefined, card: boolean): FormRole | null {
  switch (kind) {
    case "card-brand":
      return "cc-type"
    case "month":
      return card ? "cc-exp-month" : "bday-month"
    case "future-year":
      return card ? "cc-exp-year" : null
    case "past-year":
      return "bday-year"
    case "day":
      return "bday-day"
    case "country":
      return "country"
    case "region":
      return "address-level1"
  }
  return null
}

const BDAY = CLUES.find(([role]) => role === "bday")![1]

/** Whether a group a few levels around the field (a fieldset's legend, a labelled group) says it's a birth date's. */
function bdayGroup(el: Element): boolean {
  const form = formOf(el)
  const root = el.getRootNode() as Document | ShadowRoot
  let node = el.parentElement
  for (let depth = 0; node && depth < 4 && node !== form && node !== document.body; depth++, node = node.parentElement) {
    const named = (node.getAttribute("aria-labelledby") ?? "").split(/\s+/).filter(Boolean).map((id) => root.getElementById?.(id)?.textContent ?? "")
    const text = plain([node.querySelector(":scope > legend")?.textContent ?? "", node.getAttribute("aria-label") ?? "", ...named].join(" ").slice(0, 200))
    if (BDAY.test(text)) return true
  }
  return false
}

/**
 * Selects and date parts with no role of their own: their options, or what's
 * around them, say. A list of card brands is the card's type, and one of
 * birth years or days a birthday's, wherever they are; so is any part in a
 * group that says it's a birth date's, a card's form included. A bare
 * "Month" or "Year" is a card's expiry only in a cluster that has a card
 * field other than a security code, and not when it sits with a birthday's
 * day or year; a guessed expiry part with no other part beside it goes back
 * to nothing. A payment provider's frame holds one part alone.
 */
function resolveParts(found: Candidate[], graph: FormGraph) {
  const scope = (c: Candidate) => graph.clusterOf(c.el)
  const kinds = new Map<Candidate, ReturnType<typeof optionsKind>>()
  for (const c of found) if (!c.role && c.el instanceof HTMLSelectElement) kinds.set(c, optionsKind(c.el))
  const inBday = new Set(found.filter((c) => bdayGroup(c.el)))
  for (const c of found) {
    if (c.role) continue
    const kind = kinds.get(c)
    if (kind === "card-brand" || kind === "past-year" || kind === "day") c.role = roleFromOptions(kind, false)
    else if (inBday.has(c)) c.role = bdayPart(c.display + c.code) ?? roleFromOptions(kind, false)
  }
  // A card's fields make their cluster a card's: not a security code alone, nor a list of brands with no name of its own (a filter's).
  const cardScopes = new Set(found.filter((c) => c.role && formKindOf(c.role) === "card" && c.role !== "cc-csc" && kinds.get(c) !== "card-brand").map(scope))
  const payFrame = inPaymentFrame()
  const inCard = (c: Candidate) => !inBday.has(c) && (payFrame || cardScopes.has(scope(c)))
  const guessed = new Set<Candidate>()
  // In a card's cluster, "Month" and "Year" are its expiry's; anywhere, the options say.
  const resolve = (c: Candidate, card: boolean) => {
    const text = c.display + c.code
    const expiry: FormRole | null = !card ? null : MONTH.test(text) ? "cc-exp-month" : YEAR.test(text) ? "cc-exp-year" : null
    c.role = expiry ?? roleFromOptions(kinds.get(c), card)
    if (c.role) guessed.add(c)
  }
  // Years still to come are never a birthday's: those first, so a month beside one knows it.
  for (const c of found) if (!c.role && kinds.get(c) === "future-year") resolve(c, inCard(c))
  // The birthday's part a bare month or year is (its month, or its year), when it's right beside a
  // birthday's day, year, or month with its day, that still lacks that part, and not right beside an
  // expiry's part still without its other. A select is what its options say; a box, what it's called.
  // Not beside one in a group that names the birth date: its parts are all in the group, and what's
  // outside is something else's.
  const birthdayNear = (i: number): FormRole | null => {
    const at = (j: number) => {
      const n = found[j]
      return n && !inBday.has(n) && scope(n) === scope(found[i]) ? n.role : null
    }
    const without = (j: number, role: FormRole, reach: number[]) => !reach.some((d) => at(j + d) === role)
    const near = (want: (j: number, role: FormRole) => boolean) =>
      [i - 1, i + 1].some((j) => {
        const role = at(j)
        return !!role && want(j, role)
      })
    const kind = kinds.get(found[i])
    const text = found[i].display + found[i].code
    const part = kind === "month" || (!kind && MONTH.test(text)) ? "bday-month" : !kind && YEAR.test(text) ? "bday-year" : null
    if (!part) return null
    const bday = near((j, r) => (r === "bday-day" || r === "bday-year" || (r === "bday-month" && !without(j, "bday-day", [-1, 1]))) && without(j, part, [-2, -1, 0, 1, 2]))
    const expiry = near((j, r) => (r === "cc-exp-year" && without(j, "cc-exp-month", [-1, 1])) || (r === "cc-exp-month" && without(j, "cc-exp-year", [-1, 1])))
    return bday && !expiry ? part : null
  }
  found.forEach((c, i) => {
    if (!c.role) {
      c.role = birthdayNear(i)
      if (!c.role) resolve(c, inCard(c))
    }
  })
  if (payFrame) return
  const beside = (c: Candidate, is: (role: FormRole) => boolean) => found.some((o) => o !== c && o.role && is(o.role) && scope(o) === scope(c))
  for (const c of guessed) if ((c.role === "cc-exp-month" && !beside(c, (r) => r === "cc-exp-year")) || (c.role === "cc-exp-year" && !beside(c, (r) => r === "cc-exp-month"))) c.role = null
  // A list of brands with no other card field around it is a filter or a setting, not a card's type.
  for (const [c, kind] of kinds) if (kind === "card-brand" && !beside(c, (r) => formKindOf(r) === "card")) c.role = null
}

// ---- The page ------------------------------------------------------------------

const eligible = (el: Element): el is FormControl =>
  (el instanceof HTMLInputElement && !SKIP_TYPES.has((el.getAttribute("type") || "text").toLowerCase())) || el instanceof HTMLSelectElement || el instanceof HTMLTextAreaElement

interface Candidate {
  el: FormControl
  role: FormRole | null
  display: string
  code: string
  maxLength: number
}

function codeOf(el: Element): string {
  return plain([el.id, el.getAttribute("name"), el.getAttribute("data-testid")].filter(Boolean).join(" ").replace(/[_\-[\].]+/g, " "))
}

/**
 * Every visible identity or payment field in the page, by role and section.
 * Takes a scan's graph (graph.ts), shared with scanPage, or the roots to make one.
 */
export function scanForms(source: ScanSource = openRoots()): FormField[] {
  const graph = graphOf(source)
  const found: Candidate[] = []
  for (const el of graph.controls) {
    if (!eligible(el)) continue
    const ac = autocompleteRole(el)
    if (ac === "login") continue
    const display = plain(graph.label(el))
    const code = codeOf(el)
    let role = ac ?? fromText(display, code)
    // A security code is three or four digits: a longer box guessed from its words is some other code's.
    if (!ac && role === "cc-csc" && el instanceof HTMLInputElement && el.maxLength >= 5) role = null
    // A street address in one box is a textarea.
    if (role === "address-line1" && el instanceof HTMLTextAreaElement) role = "street-address"
    if (el instanceof HTMLTextAreaElement && role && role !== "street-address") role = null
    // A box for a full date wants the birthday whole.
    if (el instanceof HTMLInputElement && el.type === "date" && role?.startsWith("bday")) role = "bday"
    if (el instanceof HTMLInputElement && el.type === "month" && role?.startsWith("cc-exp")) role = "cc-exp"
    if (el instanceof HTMLInputElement && el.type === "email" && !role) role = "email"
    if (el instanceof HTMLInputElement && el.type === "tel" && !role) role = "tel"
    // A phone box that opens a list of choices is the calling code beside the number.
    if ((role === "tel" || role === "tel-national") && el.getAttribute("role") === "combobox") role = "tel-country-code"
    found.push({ el, role, display, code, maxLength: el instanceof HTMLInputElement && el.maxLength > 0 ? el.maxLength : 0 })
  }
  splitCardBoxes(found)
  resolveParts(found, graph)
  // After the selects: an expiry in month and year dropdowns counts.
  notACard(found, graph)
  outOfContext(found, graph)
  consecutiveAddressLines(found, graph)
  const fields = sectionsOf(found.filter((c): c is Candidate & { role: FormRole } => c.role !== null))
  // One lone box guessed from its text (a newsletter's email, a phone
  // number on its own) isn't an address form; one the site marked is.
  const tokened = new Set(found.filter((c) => autocompleteRole(c.el) !== null).map((c) => c.el))
  const size = new Map<string, number>()
  for (const f of fields) size.set(f.section, (size.get(f.section) ?? 0) + 1)
  // A newsletter's one email box is a subscription, autocomplete or not; a
  // checkout's email beside a "Subscribe to our newsletter" box isn't.
  const newsletter = (f: FormField) => {
    if (f.role !== "email") return false
    const text = plain(`${graph.label(f.el)} ${codeOf(f.el)} ${graph.context(graph.clusterOf(f.el))}`)
    return NEWSLETTER.test(text) && !PAYMENT_CONTEXT.test(text) && !saysAddress(text)
  }
  // An email and a phone box under a discount or text-alerts offer (a store's "Save 10%" popup) is a
  // marketing sign-up, not a contact form: neither box is filled. A contact form asks for a name too.
  const section = new Map<string, FormField[]>()
  for (const f of fields) section.set(f.section, [...(section.get(f.section) ?? []), f])
  // Only when they're the page's only identity boxes, and the page isn't a checkout's or an address's.
  const page = plain(`${location.pathname} ${document.title}`)
  const marketing = (own: FormField[]) => {
    if (fields.length > 2 || PAYMENT_CONTEXT.test(page) || saysAddress(page)) return false
    if (own.length !== 2 || !own.some((f) => f.role === "email") || !own.every((f) => f.role === "email" || f.role === "tel")) return false
    const text = plain(`${own.map((f) => `${graph.label(f.el)} ${codeOf(f.el)}`).join(" ")} ${graph.context(graph.clusterOf(own[0].el))}`)
    return (NEWSLETTER.test(text) || OPT_IN.test(text)) && !PAYMENT_CONTEXT.test(text) && !saysAddress(text)
  }
  const promo = new Set([...section].filter(([, own]) => marketing(own)).map(([s]) => s))
  return fields.filter((f) => f.kind === "card" || (!promo.has(f.section) && (size.get(f.section)! > 1 || (tokened.has(f.el) && !newsletter(f)))))
}

/** A store's offer for an email and a phone number: a discount for signing up, or marketing by text (not order updates). */
const OPT_IN = w(/\b(save \d+|\d+ off|exclusive (offers?|deals?)|(text|sms) offers|marketing (text )?messages|sign(ing)? up (via|by|for) texts?)\b/)

/** A newsletter's or an updates list's words, around a lone email box. */
const NEWSLETTER = w(/\b(newsletters?|subscribe|subscription|mailing list|sign ?up for|get (the )?(latest|updates)|email updates|stay (in touch|updated|informed)|join our|inbox|emails? sign ?up)\b/)
/**
 * Words that put a lone expiry or security code on a card: a payment's, not
 * a texted code's or a link's. A saved card's brand counts where it can be
 * nothing else ("Mastercard", "Visa ending in 4242", "Discover •••• 1117"):
 * "visa" and "discover" alone are other things' words too.
 */
const PAYMENT_CONTEXT = w(/\b(card|credit|debit|cc|cvc2?|cvv2?|cvn|csc|payment|pay|billing|checkout|kreditkarte|tarjeta|carte|carta|cartao|kaart|zahlung|paiement|pago|pagamento|カード|卡|支付|mastercard|amex|american express|diners club|jcb|unionpay|(visa|discover) (ending|ends|x*\d{4}))\b/)
/** A code sent to the user, or an authenticator's or the bank's own check: never the three digits on a card. */
const SENT_CODE = w(/\b(texted|sms|text message|emailed|we sent|sent (you |a |the )?(\d+[- ]digit )?(verification |security )?code|resend( code| it)?|one[- ]time|authenticator|3 ?d ?secure|verified by visa|visa secure|securecode|identity check|safekey|protectbuy)\b/)
/** An address's own boxes, beside which a region or city is one. */
const ADDRESS_ROLES: ReadonlySet<FormRole | null> = new Set(["street-address", "address-line1", "address-line2", "address-line3", "postal-code", "address-level2", "address-level1", "country"])
const COUNTRY = w(/\b(country|nation|pais|pays|paese|land|国|страна)\b/)
/** An email address is no postal address's word. */
const EMAIL_ADDRESS = /\be ?mail address(es)?\b/g
const saysAddress = (text: string) => ADDRESS_CONTEXT.test(text.replace(EMAIL_ADDRESS, " "))
const ADDRESS_CONTEXT = w(/\b(address|shipping|billing|delivery|ship to|deliver to|street|postal|zip|adresse|direccion|indirizzo|endereco|liefer\w*|livraison|envio|住所|地址)\b/)

/**
 * Roles guessed from text that their cluster gives no reason for: a
 * security code or expiry with no card number, name or type beside it and
 * no word of a card or payment (a share link's "Link expires"), or a security
 * code alone under words of a code that was sent (a bank's "We texted a
 * 6-digit code"); a region or city with no other address box and no
 * word of an address (an SSO form's "Data region"). A role the site marked
 * by autocomplete stays.
 */
function outOfContext(found: Candidate[], graph: FormGraph) {
  // A payment provider's frame holds one card field each (a CVC, an expiry): its host is all the context there is.
  const cardFrame = inPaymentFrame()
  for (const cluster of new Set(found.map((c) => graph.clusterOf(c.el)))) {
    const own = found.filter((c) => graph.clusterOf(c.el) === cluster && autocompleteRole(c.el) === null)
    const all = found.filter((c) => graph.clusterOf(c.el) === cluster)
    let text: string | undefined
    const says = (re: RegExp, unless?: RegExp) => {
      text ??= plain(graph.context(cluster)) + all.map((c) => c.display + c.code).join(" ")
      return re.test(unless ? text.replace(unless, " ") : text)
    }
    // A card's own form, or a provider's frame: nothing in it is out of context.
    const fullCard = cardFrame || all.some((c) => c.role === "cc-number" || c.role === "cc-name" || c.role === "cc-type")
    const card = own.filter((c) => c.role?.startsWith("cc-"))
    if (card.length && !fullCard && !says(PAYMENT_CONTEXT)) for (const c of card) c.role = null
    // A code the cluster says was sent, with no card number, name, type or expiry beside it (a bank's 3-D Secure step), is that code.
    const codes = own.filter((c) => c.role === "cc-csc")
    if (codes.length && !fullCard && !all.some((c) => EXPIRY.has(c.role)) && says(SENT_CODE)) for (const c of codes) c.role = null
    // "Country/Region" is a country's box, which needs no address beside it.
    const region = own.filter((c) => (c.role === "address-level1" || c.role === "address-level2") && !COUNTRY.test(c.display + c.code))
    if (region.length && !all.some((c) => ADDRESS_ROLES.has(c.role) && !region.includes(c)) && !says(ADDRESS_CONTEXT, EMAIL_ADDRESS))
      for (const c of region) c.role = null
  }
}

/** Whether this document is a known payment provider's card frame. */
function inPaymentFrame(): boolean {
  if (window === window.top) return false
  try {
    return paymentProvider(new URL(location.href)) !== null
  } catch {
    return false
  }
}



/** A gift card's, coupon's or balance check's words, in a cluster or the heading over it. */
const NOT_A_CARD = w(/\b(gift ?cards?|giftcard|voucher|coupon|loyalty|rewards? card|check (your )?balance|card balance)\b/)
const EXPIRY: ReadonlySet<FormRole | null> = new Set(["cc-exp", "cc-exp-month", "cc-exp-year"])

/**
 * A card number with no expiry beside it, in a cluster whose words are a
 * gift card's or a balance check's, is that card, not a payment card: it and
 * its code get no card role.
 */
function notACard(found: Candidate[], graph: FormGraph) {
  const clusters = new Set(found.filter((c) => c.role === "cc-number").map((c) => graph.clusterOf(c.el)))
  for (const cluster of clusters) {
    const own = found.filter((c) => graph.clusterOf(c.el) === cluster)
    if (!cluster || own.some((c) => EXPIRY.has(c.role)) || !NOT_A_CARD.test(plain(graph.context(cluster)))) continue
    for (const c of own) if (c.role?.startsWith("cc-")) c.role = null
  }
}

/**
 * A card number in several short boxes: the first says so (its label, name
 * or token), and the next few short boxes in the same form, with nothing of
 * their own to say, are the rest of it. Each box gets the number's role.
 */
function splitCardBoxes(found: Candidate[]) {
  for (let i = 0; i < found.length; i++) {
    const first = found[i]
    if (first.role !== "cc-number" || !first.maxLength || first.maxLength > 6) continue
    const group = [first]
    for (let j = i + 1; j < found.length && group.length < 5; j++) {
      const next = found[j]
      const short = next.el instanceof HTMLInputElement && next.maxLength > 0 && next.maxLength <= 6
      if (!short || formOf(next.el) !== formOf(first.el) || (next.role && next.role !== "cc-number")) break
      group.push(next)
    }
    if (group.length < 2) continue
    for (const c of group) c.role = "cc-number"
    for (const c of group) (c as Candidate & { split?: number }).split = group.length
    i += group.length - 1
  }
}

const SECTION_WORDS: Array<[string, RegExp]> = ([
  ["billing", /\b(billing|bill to|invoice|payment address|rechnung\w*|facturation|facturacion|fatturazione|factuur\w*)\b/],
  ["shipping", /\b(shipping|ship to|delivery|deliver to|liefer\w*|versand\w*|livraison|envio|entrega|spedizione|bezorg\w*)\b/],
] as Array<[string, RegExp]>).map(([name, re]) => [name, w(re)])

/** "billing" or "shipping" from the field's surroundings: its ancestors' names, a legend or heading in them. */
function contextSection(el: Element): string {
  let node = el.parentElement
  const form = formOf(el)
  for (let depth = 0; node && depth < 8; depth++, node = node.parentElement) {
    const own = plain([node.id, node.getAttribute("class"), node.getAttribute("aria-label"), node.getAttribute("data-section")].filter(Boolean).join(" ").replace(/[_\-]+/g, " "))
    // The heading over the field: of the node's own headings, the last one before it ("Billing address" after "Shipping address").
    const heading = Array.from(node.querySelectorAll(":scope > legend, :scope > h1, :scope > h2, :scope > h3, :scope > h4, :scope > [role=heading]"))
      .filter((h) => Boolean(h.compareDocumentPosition(el) & Node.DOCUMENT_POSITION_FOLLOWING))
      .pop()
    const text = own + plain(heading?.textContent?.slice(0, 120) ?? "")
    for (const [name, re] of SECTION_WORDS) if (re.test(text)) return name
    if (node === form || node === document.body) break
  }
  return ""
}

/** Words that say which address a box is for: a box that names one its neighbour doesn't is another address. */
const ADDRESS_KINDS = w(/\b(home|work|office|business|company|billing|bill to|invoice|shipping|ship to|delivery|deliver to|mailing|postal|physical|residential|permanent|temporary|current|previous|former|prior|old|new|alternate|alternative|other|different|primary|legal|registered|school|campus)\b/, "gu")
const addressKinds = (c: Candidate) => new Set((c.display + c.code).match(ADDRESS_KINDS) ?? [])

/**
 * Street lines one after the other are one address's lines. A box whose
 * text only says "address" ("Address (optional)", a second box under one
 * "Street address" label) right after an address's first or second line,
 * with no other box between them (a field of ours or not), in the same
 * form, cluster and fieldset and the same shipping or billing block, is
 * that address's next line: left as a first line, it would start a new
 * section (see sectionsOf) and cut the address off from its own city, state
 * and postal code. Only a role guessed from text is changed, never one the
 * site marked by autocomplete, and never a box that names another address
 * than the one before ("Home address", then "Work address"). Two address
 * blocks have a city or postal code between their streets, and stay two.
 */
function consecutiveAddressLines(found: Candidate[], graph: FormGraph) {
  for (let i = 1; i < found.length; i++) {
    const prev = found[i - 1]
    const c = found[i]
    if (c.role !== "address-line1" || (prev.role !== "address-line1" && prev.role !== "address-line2")) continue
    if (!(c.el instanceof HTMLInputElement) || autocompleteRole(c.el) !== null) continue
    if (formOf(c.el) !== formOf(prev.el) || graph.clusterOf(c.el) !== graph.clusterOf(prev.el) || c.el.closest("fieldset") !== prev.el.closest("fieldset")) continue
    if ((tokenSection(c.el) || contextSection(c.el)) !== (tokenSection(prev.el) || contextSection(prev.el))) continue
    const before = addressKinds(prev)
    if ([...addressKinds(c)].some((kind) => !before.has(kind))) continue
    c.role = prev.role === "address-line1" ? "address-line2" : "address-line3"
  }
}

/**
 * Groups fields into sections: per form (or the page, for fields outside
 * one), then by the autocomplete section words, then by their
 * surroundings (a "Billing address" fieldset), and a role seen twice
 * without either starts a new section (two address blocks one after the
 * other). Card fields are a section of their own in each form.
 */
function sectionsOf(found: Array<Candidate & { role: FormRole; split?: number }>): FormField[] {
  const forms: Array<HTMLFormElement | null> = []
  const out: FormField[] = []
  const counters = new Map<string, { n: number; seen: Set<FormRole> }>()
  for (const c of found) {
    const form = formOf(c.el)
    if (!forms.includes(form)) forms.push(form)
    const kind = formKindOf(c.role)
    const tag = tokenSection(c.el) || contextSection(c.el)
    const base = `${forms.indexOf(form)}:${kind}:${tag}`
    let counter = counters.get(base)
    if (!counter) counters.set(base, (counter = { n: 0, seen: new Set() }))
    const repeats = counter.seen.has(c.role) && !c.split && kind === "identity"
    if (repeats) counter = { n: counter.n + 1, seen: new Set() }
    counters.set(base, counter)
    counter.seen.add(c.role)
    out.push({ el: c.el, role: c.role, kind, section: `${base}:${counter.n}`, split: c.split, form, parent: c.el.parentNode })
  }
  return out
}

/** The fields of one section; for a card, every card field of the scan (a card is one per page in practice). */
export function sectionFields(fields: FormField[], section: string | undefined, kind: FormKind): FormField[] {
  return fields.filter((f) => f.kind === kind && (kind === "card" || section === undefined || f.section === section))
}
