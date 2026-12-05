// The top page each tab shows, as the browser reports it. A single-page app
// moves with history.pushState: no document loads, so webNavigation's
// onCommitted never fires, but the page is a new one, and what belonged to
// the page before it (the corner sign-in offer, a submitted login waiting to
// be judged) belongs to that page.
//
// An update that only replaced the same URL (a re-render's
// history.replaceState) is no navigation at all.

/**
 * A page as the corner offer counts them: its URL less any #fragment, so an
 * in-page jump is the same page, and another path or query is not.
 */
export function pageOf(url: string): string {
  try {
    const u = new URL(url)
    return u.origin + u.pathname + u.search
  } catch {
    return url
  }
}

/** What moving the top page to another URL ends in the background. */
export interface PageVisit {
  /** The corner offer in the tab goes, unless it is for `url`'s page (bg/universal.ts navigated). */
  offer(tabId: number, url: string): void
  /** The tab's top page is now at `url` (bg/save.ts, Saver.navigated). */
  visited(tabId: number, url: string): void
}

/** The URL of each tab's top page, as last reported. */
export class TopPages {
  private urls = new Map<number, string>()
  constructor(private visit: PageVisit) {}

  /** The tab's top page loaded (onCommitted): what an app's own move is measured from. */
  committed(tabId: number, url: string) {
    this.urls.set(tabId, url)
  }

  /**
   * The tab's top page is `url`, as a message from that page's own frame says:
   * a worker that woke for it has no record of what the tab shows, so it takes
   * this one, and the page's next history update is measured from it (a
   * replaceState of the same URL is no move).
   */
  seen(tabId: number, url: string) {
    if (!this.urls.has(tabId)) this.urls.set(tabId, url)
  }

  /**
   * The tab's top page updated its history state (onHistoryStateUpdated):
   * whether it's another page, and if so the page it was is done. Only the
   * top frame moves the page a tab shows.
   */
  moved(d: { tabId: number; frameId: number; url: string }): boolean {
    if (d.frameId !== 0 || this.urls.get(d.tabId) === d.url) return false
    this.urls.set(d.tabId, d.url)
    this.visit.offer(d.tabId, d.url)
    this.visit.visited(d.tabId, d.url)
    return true
  }

  forget(tabId: number) {
    this.urls.delete(tabId)
  }
}
