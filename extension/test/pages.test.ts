import { describe, expect, test } from "bun:test"
import { pageOf, TopPages } from "../src/bg/pages"

/** A tab's page moving, as the browser reports it, and what it ended. */
function pages() {
  const ended: string[] = []
  const top = new TopPages({
    offer: (tabId, url) => ended.push(`offer ${tabId} ${url}`),
    visited: (tabId, url) => ended.push(`visited ${tabId} ${url}`),
  })
  return { top, ended }
}

describe("a tab's top page", () => {
  test("an app's own move to another URL is a new page, and the one before it ends", () => {
    const { top, ended } = pages()
    top.committed(1, "https://app.example.com/login")
    expect(top.moved({ tabId: 1, frameId: 0, url: "https://app.example.com/home" })).toBe(true)
    // The corner offer goes first, then the page is the new one.
    expect(ended).toEqual(["offer 1 https://app.example.com/home", "visited 1 https://app.example.com/home"])
    // Asking again for the same URL says nothing more.
    expect(top.moved({ tabId: 1, frameId: 0, url: "https://app.example.com/home" })).toBe(false)
    expect(ended).toHaveLength(2)
  })

  test("replacing the same URL is no navigation", () => {
    const { top, ended } = pages()
    top.committed(1, "https://app.example.com/login")
    expect(top.moved({ tabId: 1, frameId: 0, url: "https://app.example.com/login" })).toBe(false)
    expect(ended).toEqual([])
  })

  test("a frame below an app moving on says nothing of the tab's page", () => {
    const { top, ended } = pages()
    top.committed(1, "https://app.example.com/login")
    expect(top.moved({ tabId: 1, frameId: 3, url: "https://app.example.com/checkout" })).toBe(false)
    expect(ended).toEqual([])
    // And that frame's URL left no mark for the top page's own next move.
    expect(top.moved({ tabId: 1, frameId: 0, url: "https://app.example.com/login" })).toBe(false)
    expect(top.moved({ tabId: 1, frameId: 0, url: "https://app.example.com/home" })).toBe(true)
  })

  test("a page's own message after the worker woke seeds the tab's page", () => {
    const { top, ended } = pages()
    // The worker has no record of the tab: the page's own message says what it shows.
    top.seen(1, "https://app.example.com/home")
    // A re-render that replaces the same URL isn't a page.
    expect(top.moved({ tabId: 1, frameId: 0, url: "https://app.example.com/home" })).toBe(false)
    expect(ended).toEqual([])
    // Another URL still is.
    expect(top.moved({ tabId: 1, frameId: 0, url: "https://app.example.com/account" })).toBe(true)
    expect(ended).toEqual(["offer 1 https://app.example.com/account", "visited 1 https://app.example.com/account"])
  })

  test("what a page's own message says never replaces what the browser reported", () => {
    const { top, ended } = pages()
    top.committed(1, "https://app.example.com/login")
    top.seen(1, "https://app.example.com/home")
    expect(top.moved({ tabId: 1, frameId: 0, url: "https://app.example.com/login" })).toBe(false)
    expect(top.moved({ tabId: 1, frameId: 0, url: "https://app.example.com/home" })).toBe(true)
    expect(ended).toEqual(["offer 1 https://app.example.com/home", "visited 1 https://app.example.com/home"])
  })

  test("each tab has its own page, and a closed tab's is forgotten", () => {
    const { top, ended } = pages()
    top.committed(1, "https://app.example.com/login")
    top.committed(2, "https://other.example.net/")
    expect(top.moved({ tabId: 2, frameId: 0, url: "https://other.example.net/home" })).toBe(true)
    expect(top.moved({ tabId: 1, frameId: 0, url: "https://app.example.com/login" })).toBe(false)
    top.forget(2)
    // A tab whose page nothing reported is another page: its offer and its old capture can't be either.
    expect(top.moved({ tabId: 2, frameId: 0, url: "https://other.example.net/home" })).toBe(true)
    expect(ended).toEqual(["offer 2 https://other.example.net/home", "visited 2 https://other.example.net/home", "offer 2 https://other.example.net/home", "visited 2 https://other.example.net/home"])
  })
})

describe("a page, as the corner offer counts them", () => {
  test("is its URL less any #fragment: another path or query is another page", () => {
    expect(pageOf("https://app.example.com/login#help")).toBe("https://app.example.com/login")
    expect(pageOf("https://app.example.com/login")).toBe(pageOf("https://app.example.com/login#"))
    expect(pageOf("https://app.example.com/login?next=1")).not.toBe(pageOf("https://app.example.com/login"))
    expect(pageOf("https://app.example.com/signin")).not.toBe(pageOf("https://app.example.com/login"))
  })
})
