// Items: search, an item's page (its fields, secrets masked until shown, each
// copyable), and adding, editing and deleting one. A password made here is
// the vault's generator's.

import { confirmAction } from "../ui/destructive"
import { h } from "../ui/dom"
import { ask, type Field, type Item, type KindSchema } from "./request"
import { announce, button, field, heading, note, secretInput, textInput } from "./ui"

type View = { kind: "list" } | { kind: "item"; id: string } | { kind: "edit"; schema: KindSchema; item?: Item }

/** Field kinds whose values are masked until shown. */
const SECRET = new Set(["password", "concealed", "otp", "pin", "secret"])
const isSecret = (kind: string) => SECRET.has(kind)

let schemas: Promise<KindSchema[]> | null = null
const kinds = () => (schemas ??= ask<{ kinds: KindSchema[] }>("schemas").then((r) => r.kinds))

async function copy(text: string, what: string) {
  await navigator.clipboard.writeText(text).then(
    () => announce(`Copied the ${what}.`),
    () => announce("Couldn’t copy."),
  )
}

export class Items {
  private view: View = { kind: "list" }
  private query = ""

  constructor(private pane: HTMLElement) {}

  async render() {
    // An open editor isn't redrawn under the person typing in it.
    if (this.view.kind === "edit" && this.pane.querySelector(".editor")) return
    if (this.view.kind === "item") return this.item(this.view.id)
    if (this.view.kind === "edit") return this.editor(this.view.schema, this.view.item)
    return this.list()
  }

  private go(view: View) {
    this.view = view
    void this.render()
  }

  private async list() {
    const { box, input } = textInput({ placeholder: "Search", "aria-label": "Search items", type: "search" })
    input.value = this.query
    const add = button("New login", true)
    add.addEventListener("click", async () => {
      const login = (await kinds()).find((k) => k.kind === "login")
      if (login) this.go({ kind: "edit", schema: login })
    })
    const list = h("ul", { class: "list" })
    let revision = 0
    const fill = async () => {
      const current = ++revision
      let items: Item[] = []
      try {
        items = (await ask<{ items: Item[] }>("items", { query: this.query })).items
      } catch (err) {
        if (current === revision) list.replaceChildren(h("li", { class: "empty" }, (err as Error).message))
        return
      }
      if (revision !== current || !list.isConnected) return
      if (!items.length) {
        list.replaceChildren(h("li", { class: "empty" }, this.query ? "No matching items." : "Nothing here yet. Logins you save in the browser land here, and so does everything your other devices hold."))
        return
      }
      list.replaceChildren(
        ...items.map((item) => {
          const row = h("button", { class: "item", type: "button" }, h("span", { class: "text" }, h("span", { class: "title" }, item.label), h("span", { class: "detail" }, item.detail ?? item.kind)))
          row.addEventListener("click", () => this.go({ kind: "item", id: item.id }))
          return h("li", {}, row)
        }),
      )
    }
    let timer: ReturnType<typeof setTimeout> | undefined
    input.addEventListener("input", () => {
      revision++
      this.query = input.value
      clearTimeout(timer)
      timer = setTimeout(() => void fill(), 120)
    })
    this.pane.replaceChildren(h("h2", {}, "Items"), h("div", { class: "toolbar" }, box, add), list)
    await fill()
  }

  private async item(id: string) {
    let item: Item
    try {
      item = (await ask<{ item: Item }>("item", { id })).item
    } catch {
      return this.go({ kind: "list" })
    }
    const back = button("All items")
    back.addEventListener("click", () => this.go({ kind: "list" }))
    const edit = button("Edit")
    edit.addEventListener("click", async () => {
      const schema = (await kinds()).find((k) => k.kind === item.kind)
      if (schema) this.go({ kind: "edit", schema, item })
    })
    const remove = h("button", { class: "btn danger", type: "button" }, "Delete")
    confirmAction(remove, `Delete ${item.label}? It moves to Recently Deleted on every device.`, `Delete ${item.kind}`, async () => {
      await ask("item-remove", { id: item.id })
      this.go({ kind: "list" })
    })
    const fields = item.fields.filter((f) => f.value !== "").map((f) => fieldRow(f))
    this.pane.replaceChildren(
      h("div", { class: "toolbar" }, back, h("span", { class: "spacer" }), edit),
      heading(item.label, item.kind),
      h("div", { class: "detail-fields" }, ...(fields.length ? fields : [h("p", { class: "muted" }, "No fields.")])),
      h("div", { class: "row-actions" }, remove),
    )
  }

  private async editor(schema: KindSchema, item?: Item) {
    const inputs = new Map<string, HTMLInputElement | HTMLTextAreaElement>()
    const name = textInput({ placeholder: "Title", "aria-label": "Title", "data-autofocus": "" })
    name.input.value = item?.label ?? ""
    const rows: HTMLElement[] = [field("Title", name.box)]
    for (const f of schema.fields) {
      if (f.kind === "file") continue
      const value = item?.fields.find((x) => x.name === f.name)?.value ?? ""
      if (f.multiline) {
        const area = h("textarea", { "aria-label": f.name })
        area.value = value
        inputs.set(f.name, area)
        rows.push(field(f.name, h("div", { class: "input" }, area)))
      } else if (isSecret(f.kind)) {
        const s = secretInput(f.name, f.kind === "password" ? "new-password" : "off")
        s.input.value = value
        inputs.set(f.name, s.input)
        let extra: HTMLElement | null = null
        if (f.kind === "password") {
          extra = button("Generate")
          extra.addEventListener("click", async () => {
            const made = await ask<{ password: string }>("password", { length: 20, symbols: true }).catch(() => null)
            if (!made) return
            s.input.value = made.password
            s.input.type = "text"
          })
        }
        rows.push(field(f.name, s.box, extra ?? undefined))
      } else {
        const t = textInput({ "aria-label": f.name, ...(f.kind === "url" ? { type: "url", placeholder: "https://" } : {}) })
        t.input.value = value
        inputs.set(f.name, t.input)
        rows.push(field(f.name, t.box))
      }
    }
    const said = h("div")
    const save = button(item ? "Save" : `Add ${schema.singular}`, true)
    const cancel = button("Cancel")
    cancel.addEventListener("click", () => this.go(item ? { kind: "item", id: item.id } : { kind: "list" }))
    save.addEventListener("click", async () => {
      const fields: Array<{ name: string; kind: null; value: string }> = []
      const unset: string[] = []
      for (const [fieldName, input] of inputs) {
        const before = item?.fields.find((x) => x.name === fieldName)?.value ?? ""
        if (input.value === before) continue
        if (input.value === "") unset.push(fieldName)
        else fields.push({ name: fieldName, kind: null, value: input.value })
      }
      const title = name.input.value.trim()
      try {
        if (item) {
          const changed = await ask<{ item: Item }>("item-set", { id: item.id, name: title !== item.label ? title : null, fields, unset })
          this.go({ kind: "item", id: changed.item.id })
        } else {
          const made = await ask<{ item: Item }>("item-new", { kind: schema.kind, name: title || null, fields })
          this.go({ kind: "item", id: made.item.id })
        }
        announce("Saved.")
      } catch (err) {
        said.replaceChildren(note((err as Error).message, true))
      }
    })
    this.pane.replaceChildren(h("div", { class: "panel editor" }, heading(item ? `Edit ${item.label}` : `New ${schema.singular}`), ...rows, said, h("div", { class: "row-actions" }, save, cancel)))
    this.pane.querySelector<HTMLElement>("[data-autofocus]")?.focus()
  }
}

/** One field on an item's page: its value (masked when secret) and Copy. */
function fieldRow(f: Field): HTMLElement {
  const secret = isSecret(f.kind)
  const value = h("span", { class: secret ? "secret-value" : "" }, secret ? "••••••••" : f.value)
  const actions = h("div", { class: "row-actions" })
  if (secret) {
    const show = button("Show")
    show.addEventListener("click", () => {
      const showing = show.textContent === "Hide"
      value.textContent = showing ? "••••••••" : f.value
      show.textContent = showing ? "Show" : "Hide"
    })
    actions.append(show)
  }
  const c = button("Copy")
  c.addEventListener("click", () => void copy(f.value, f.name))
  actions.append(c)
  return h("div", { class: "field" }, h("span", { class: "name" }, f.name), h("div", { class: "toolbar" }, value, h("span", { class: "spacer" }), actions))
}
