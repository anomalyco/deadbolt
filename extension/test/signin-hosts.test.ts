import { expect, test } from "bun:test"
import { agentSignInHost, signInHost } from "../src/bg/autofill"
import { initiatesSso, isChooserPage, isProviderPage, isSignInPage, provider, returnsTo, savedAtProvider, savedForSignInOrigin } from "../src/signin"

test("Rust and TypeScript enumerate exactly the same saved provider hosts", async () => {
  const rust = await Bun.file(new URL("../../crates/core/src/listing.rs", import.meta.url)).text()
  const table = rust.split("pub const SIGN_IN_SAVED_HOSTS")[1].split("];")[0]
  // rustfmt may place tuples across lines.
  const parsed = [...table.matchAll(/\(\s*"([^"]+)",\s*&\[([^\]]+)\],?\s*\)/g)]
  expect(parsed.length).toBe(11)
  for (const [, id, raw] of parsed) {
    const p = provider(id!)
    expect([...raw!.matchAll(/"([^"]+)"/g)].map((m) => m[1]).sort()).toEqual([...p.hosts, ...p.savedHosts ?? []].sort())
    for (const host of [...p.hosts, ...p.savedHosts ?? []]) expect(savedAtProvider(p, `https://${host}`)).toBe(true)
  }
})

test("provider roots work without admitting user-content hosts or ordinary sibling origins", () => {
  for (const host of ["google.com", "www.google.com", "mail.google.com"]) expect(savedForSignInOrigin(`https://${host}`, "https://accounts.google.com")).toBe(true)
  for (const saved of ["https://sites.google.com", "https://promo.google.com", "http://google.com", "https://google.com:8443"]) expect(savedAtProvider(provider("google"), saved)).toBe(false)
  expect(savedAtProvider(provider("github"), "https://gist.github.com")).toBe(false)
  expect(savedForSignInOrigin("https://app.test", "https://www.app.test")).toBe(false)
  expect(savedForSignInOrigin("https://app.test", "https://accounts.app.test")).toBe(false)
})

test("iCloud stores first-party Apple logins without becoming an Apple sign-in endpoint", () => {
  const apple = provider("apple")
  for (const url of ["https://icloud.com", "https://www.icloud.com"]) {
    expect(savedAtProvider(apple, url)).toBe(true)
    expect(savedForSignInOrigin(url, "https://idmsa.apple.com")).toBe(true)
    expect(isProviderPage(apple, url)).toBe(false)
    expect(isSignInPage(apple, url)).toBe(false)
  }
})

test("SAML2 pages and Microsoft choosers are recognized without settings or ports", () => {
  expect(isSignInPage(provider("google"), "https://accounts.google.com/o/saml2/idp")).toBe(true)
  expect(isSignInPage(provider("microsoft"), "https://login.microsoftonline.com/tenant.test/saml2")).toBe(true)
  expect(isChooserPage(provider("microsoft"), "https://login.live.com")).toBe(true)
  expect(isSignInPage(provider("google"), "https://accounts.google.com/o/saml2/settings")).toBe(false)
})

test("nested return without a destination is unknown; foreign always wins", () => {
  const p = provider("google")
  const inner = "https://accounts.google.com/o/saml2/idp"
  const url = `https://accounts.google.com/ServiceLogin?continue=${encodeURIComponent(inner)}`
  expect(returnsTo(p, url, "app.test")).toBe("none")
  expect(returnsTo(p, url + "&next=https://app.test", "app.test")).toBe("none")
  expect(returnsTo(p, url + "&next=https://evil.test", "app.test")).toBe("foreign")
  expect(returnsTo(p, `https://accounts.google.com/ServiceLogin?continue=${encodeURIComponent(inner + "?next=https://app.test")}`, "app.test")).toBe("home")
})

test("X redirect_after_login and product-host login walls reject foreign and bare login targets", () => {
  const x = provider("x")
  const gh = provider("github")
  expect(returnsTo(x, "https://x.com/i/flow/login?redirect_after_login=%2Fsomeone%2Fstatus%2F456", "ycombinator.com")).toBe("foreign")
  expect(initiatesSso(x, "https://x.com/i/flow/login?redirect_after_login=%2Fsomeone%2Fstatus%2F456", "ycombinator.com")).toBe(false)
  expect(initiatesSso(x, "https://x.com/i/flow/login", "ycombinator.com")).toBe(false)
  expect(initiatesSso(x, "https://x.com/i/oauth2/authorize?client_id=abc", "app.test")).toBe(true)
  expect(initiatesSso(gh, "https://github.com/login?return_to=%2Forg%2Fprivate-repo", "ycombinator.com")).toBe(false)
  expect(initiatesSso(gh, "https://github.com/login", "ycombinator.com")).toBe(false)
  expect(initiatesSso(gh, "https://github.com/login?return_to=%2Flogin%2Foauth%2Fauthorize%3Fclient_id%3DIv1", "app.test")).toBe(true)
})

test("agentSignInHost admits HTTPS sibling subdomains of the same registrable site while keeping PSL multi-tenant suffixes, HTTP, ports and passive signInHost strict", () => {
  for (const [saved, origin] of [
    ["https://chaseonline.chase.com/", "https://secure.chase.com"],
    ["chaseonline.chase.com", "https://secure.chase.com"],
    ["https://www.fidelity.com/", "https://digital.fidelity.com"],
  ] as const) {
    expect(agentSignInHost(saved, origin)).toBe(true)
    expect(signInHost(saved, origin)).toBe(false)
  }

  // Same-tenant exact host and provider sign-in origins still pass via signInHost.
  expect(agentSignInHost("https://acme.okta.com/", "https://acme.okta.com")).toBe(true)
  expect(agentSignInHost("https://google.com/", "https://accounts.google.com")).toBe(true)

  for (const [saved, origin] of [
    ["https://evil.github.io/login", "https://good.github.io"],
    ["https://acme.okta.com/", "https://evil.okta.com"],
    ["https://acme.auth0.com/", "https://evil.auth0.com"],
    ["https://acme.atlassian.net/", "https://evil.atlassian.net"],
    ["https://acme.zendesk.com/", "https://evil.zendesk.com"],
    ["https://acme.my.salesforce.com/", "https://evil.my.salesforce.com"],
    ["https://acme.wordpress.com/", "https://evil.wordpress.com"],
    ["https://google.com/", "https://sites.google.com"],
    ["https://github.io", "https://good.github.io"],
    ["https://evil.pages.dev", "https://good.pages.dev"],
    ["https://evil.herokuapp.com", "https://good.herokuapp.com"],
    ["https://evil.workers.dev", "https://good.workers.dev"],
    ["https://evil.vercel.app", "https://good.vercel.app"],
    ["http://chaseonline.chase.com/", "https://secure.chase.com"],
    ["https://chaseonline.chase.com/", "http://secure.chase.com"],
    ["http://chaseonline.chase.com/", "http://secure.chase.com"],
    ["https://chaseonline.chase.com:8443/", "https://secure.chase.com"],
    ["https://chaseonline.chase.com/", "https://secure.chase.com:8443"],
    ["https://chase.com.evil.test/", "https://secure.chase.com"],
  ] as const) {
    expect(agentSignInHost(saved, origin)).toBe(false)
    expect(signInHost(saved, origin)).toBe(false)
  }
})
