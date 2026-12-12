// What the popup says about the tab besides its logins: Record (src/learn.ts),
// its row in Settings and the bar under the header while a recording runs or
// waits, and "Saving is off for acme.com", which undoes Never for this site.

import { confirmAction } from "./destructive"
import type { LearnReply, RecordedReply, Recording } from "../messages"
import { h, send } from "./dom"

/** 0:42, 10:00. */
const clock = (ms: number) => {
  const s = Math.max(0, Math.floor(ms / 1000))
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`
}

export interface RecordControl {
  /** Settings' "Record this tab": what it's for, its shortcut, and Record or Stop. Disabled where Chrome lets no extension in, with why. */
  row: HTMLElement
  /** Under the header, only while there's something to act on: "Recording · 0:42" and Stop, or "Recorded 38 steps on …" with Download and Delete. */
  bar: HTMLElement
  refresh(): Promise<void>
}

const ABOUT = "When a page doesn't fill right: keeps the shape of what you do here, never what you type, in a file you can send."

/**
 * Record for the popup's tab (`tab()`), whatever the vault's state. It asks
 * the background as the popup paints, and once a second only while the tab
 * records, for the clock, the time cap and a closed tab. Starting closes the
 * popup: the user does what they want recorded next.
 */
export function recordControl(tab: () => number | undefined, announce: (text: string) => void): RecordControl {
  const button = h("button", { class: "btn record", type: "button", "data-focus": "record", "aria-describedby": "record-hint" }, "Record")
  const hint = h("span", { class: "sub", id: "record-hint" }, ABOUT)
  const row = h("div", { class: "action-row" }, h("span", { class: "text" }, h("span", { class: "title" }, "Record this tab"), hint), button)
  const bar = h("div", { class: "record-bar", role: "group", "aria-label": "Recording" })
  bar.hidden = true
  const error = h("p", { class: "error", role: "alert" })
  let rec: Recording = { state: "off" }
  let shown = ""
  let shortcut = ""
  let time: HTMLElement | null = null
  let ticking: ReturnType<typeof setInterval> | undefined

  const fail = (message: string) => {
    error.textContent = message
    if (!bar.contains(error)) bar.append(error)
    bar.hidden = false
    announce(message)
  }

  const act = async (
    b: HTMLButtonElement,
    message: { type: "db:popup-learn"; on: boolean } | { type: "db:popup-recorded"; action: "download" | "delete" | "dismiss" },
    then?: (reply: Extract<RecordedReply, { ok: true }>) => void,
  ) => {
    const tabId = tab()
    if (tabId === undefined) return
    b.disabled = true
    const reply = await send<LearnReply | RecordedReply>({ ...message, tabId })
    b.disabled = false
    if (!reply?.ok) return fail(reply && "message" in reply && reply.message ? reply.message : "Deadbolt didn't answer. Try again.")
    then?.(reply as Extract<RecordedReply, { ok: true }>)
    await refresh()
  }

  const start = (b: HTMLButtonElement) => act(b, { type: "db:popup-learn", on: true }, () => window.close())
  const stop = (b: HTMLButtonElement) => act(b, { type: "db:popup-learn", on: false }, () => announce("Stopped recording."))
  button.addEventListener("click", () => void (rec.state === "on" ? stop(button) : start(button)))

  /** The clock runs only while the tab records: an idle popup asks nothing. */
  function tick(on: boolean) {
    if (on === (ticking !== undefined)) return
    if (on) ticking = setInterval(() => void refresh(), 1000)
    else {
      clearInterval(ticking)
      ticking = undefined
    }
  }

  function paint() {
    const on = rec.state === "on"
    tick(on)
    button.textContent = on ? "Stop" : "Record"
    button.classList.toggle("recording", on)
    button.disabled = rec.state === "blocked"
    button.setAttribute("aria-label", on ? "Stop recording this tab" : "Record this tab")
    hint.replaceChildren(rec.state === "blocked" ? rec.message : ABOUT, ...(shortcut && rec.state !== "blocked" ? [" ", h("kbd", {}, shortcut), on ? " stops it too." : " starts it too."] : []))
    time = null
    bar.dataset.state = rec.state
    // The row says why a page can't be recorded; the bar is for a recording.
    bar.hidden = rec.state === "off" || rec.state === "blocked"
    if (rec.state === "on") {
      time = h("span", { class: "record-time" }, clock(Date.now() - rec.startedAt))
      const stopButton = h("button", { class: "btn", type: "button" }, "Stop")
      stopButton.addEventListener("click", () => void stop(stopButton))
      return bar.replaceChildren(h("div", { class: "record-row" }, h("span", { class: "rec-dot", "aria-hidden": "true" }), h("span", { class: "record-text" }, "Recording · ", time), stopButton))
    }
    if (rec.state === "done") {
      const done = rec
      const download = h("button", { class: "btn", type: "button" }, "Download")
      download.addEventListener("click", () =>
        // The recording stays, to share the file and still Delete it after.
        void act(download, { type: "db:popup-recorded", action: "download" }, (reply) => {
          save(reply.text ?? "", `deadbolt-recording-${done.host}-${new Date().toISOString().slice(0, 10)}.jsonl`)
          announce("Downloaded the recording.")
        }),
      )
      const remove = h("button", { class: "btn", type: "button" }, "Delete")
      confirmAction(remove, `Delete the recording of ${done.host}?`, "Delete recording", () => act(remove, { type: "db:popup-recorded", action: "delete" }, () => announce("Deleted the recording.")))
      return bar.replaceChildren(
        h("span", { class: "record-text" }, `Recorded ${done.steps} ${done.steps === 1 ? "step" : "steps"} on `, h("span", { class: "mono" }, done.host)),
        h("span", { class: "record-actions" }, download, remove),
      )
    }
    bar.replaceChildren()
  }

  async function refresh() {
    const tabId = tab()
    const next = tabId === undefined ? null : await send<Recording>({ type: "db:popup-record", tabId })
    if (!next || typeof next.state !== "string") return
    rec = next
    if (time && rec.state === "on") time.textContent = clock(Date.now() - rec.startedAt)
    const key = JSON.stringify(rec.state === "on" ? [rec.state, rec.startedAt] : rec)
    if (key === shown) return
    shown = key
    paint()
  }

  void chrome.commands
    ?.getAll?.()
    .then((all) => {
      shortcut = all.find((c) => c.name === "record")?.shortcut ?? ""
      paint()
    })
    .catch(() => {})
  paint()
  return { row, bar, refresh }
}

function save(text: string, name: string) {
  const url = URL.createObjectURL(new Blob([text], { type: "application/x-ndjson" }))
  const a = h("a", { href: url, download: name })
  document.body.append(a)
  a.click()
  a.remove()
  setTimeout(() => URL.revokeObjectURL(url), 10_000)
}

/** "Saving is off for acme.com. Turn on": undoes Never for this site. */
export function savingOffLine(site: string, tabId: number | undefined, changed: () => void): HTMLElement {
  const on = h("button", { class: "link", type: "button" }, "Turn on")
  on.addEventListener("click", async () => {
    if (tabId === undefined) return
    on.setAttribute("disabled", "")
    await send<boolean>({ type: "db:popup-saving-on", tabId })
    changed()
  })
  return h("p", { class: "note saving-off" }, h("span", {}, `Saving is off for ${site}.`), on)
}
