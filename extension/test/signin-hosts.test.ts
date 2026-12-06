import { expect, test } from "bun:test"
import { isChooserPage, isProviderPage, isSignInPage, provider, returnsTo, savedAtProvider, savedForSignInOrigin } from "../src/signin"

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
