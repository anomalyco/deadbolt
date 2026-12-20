/// Pure DOM rendering helpers for the Deadbolt MV3 popup.
/// Zero `innerHTML` with untrusted data; uses `textContent` exclusively.

import type { ExtensionStatus, SyncResult, VaultItemOverview } from "./types";
import { sortItemsForOrigin } from "./match";

export function formatSyncStatus(res: SyncResult): string {
  if (res.fetched === 0 && res.pushed === 0 && res.weWant === 0 && res.peerMissing === 0) {
    return "In sync";
  }
  if (res.fetched === 0 && res.pushed === 0) {
    return `Synced: ${res.weWant} wanted, ${res.peerMissing} missing`;
  }
  const parts: string[] = [];
  if (res.fetched > 0) parts.push(`+${res.fetched} fetched`);
  if (res.pushed > 0) parts.push(`${res.pushed} pushed`);
  return `Synced: ${parts.join(", ")}`;
}

export function extractTotpUri(detail: { totp?: string; otpauth?: string; notes: string }): string | null {
  for (const cand of [detail.totp, detail.otpauth]) {
    const trimmed = (cand ?? "").trim();
    if (trimmed.startsWith("otpauth://totp/")) return trimmed;
  }
  for (const line of detail.notes.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (trimmed.startsWith("otpauth://totp/")) return trimmed;
  }
  return null;
}

export function formatTotpCode(code: string): string {
  if (code.length === 6) return `${code.slice(0, 3)} ${code.slice(3)}`;
  if (code.length === 8) return `${code.slice(0, 4)} ${code.slice(4)}`;
  return code;
}

export function renderTotp(formattedCode: string | null, remainingSecs: number | null): void {
  const row = el("detail-totp-row");
  if (formattedCode === null) {
    row.classList.add("hidden");
    el("detail-totp-code").textContent = "——— ———";
    el("detail-totp-rem").textContent = "";
    return;
  }
  row.classList.remove("hidden");
  el("detail-totp-code").textContent = formattedCode;
  const remEl = el("detail-totp-rem");
  remEl.textContent = remainingSecs === null ? "" : `${remainingSecs}s`;
  remEl.classList.toggle("totp-low", remainingSecs !== null && remainingSecs <= 5);
}

export interface TemplateInfo {
  id: string;
  name: string;
}

export interface ItemDetail {
  id: string;
  title: string;
  username: string;
  password: string;
  url: string;
  notes: string;
  template: string;
  tags: string[];
  totp?: string;
  otpauth?: string;
}

export function el<T extends HTMLElement>(id: string): T {
  const node = document.getElementById(id);
  if (!node) throw new Error(`missing element #${id}`);
  return node as T;
}

export function showScreen(name: "init" | "kit" | "unlock" | "main"): void {
  el("screen-init").classList.toggle("hidden", name !== "init");
  el("screen-kit").classList.toggle("hidden", name !== "kit");
  el("screen-unlock").classList.toggle("hidden", name !== "unlock");
  el("screen-main").classList.toggle("hidden", name !== "main");
  el("btn-lock").classList.toggle("hidden", name !== "main");
}

export function showTab(name: "items" | "devices" | "activity" | "settings"): void {
  for (const btn of document.querySelectorAll<HTMLButtonElement>(".tab")) {
    btn.classList.toggle("active", btn.dataset.tab === name);
  }
  el("tab-items").classList.toggle("hidden", name !== "items");
  el("tab-devices").classList.toggle("hidden", name !== "devices");
  el("tab-activity").classList.toggle("hidden", name !== "activity");
  el("tab-settings").classList.toggle("hidden", name !== "settings");
}

export function showItemsView(view: "list" | "detail" | "form"): void {
  el("items-list-view").classList.toggle("hidden", view !== "list");
  el("item-detail-view").classList.toggle("hidden", view !== "detail");
  el("item-form-view").classList.toggle("hidden", view !== "form");
}

export function renderHeader(status: ExtensionStatus): void {
  el("vault-title").textContent = status.vaultName || "Deadbolt";
  const pill = el("relay-pill");
  pill.classList.remove("pill-muted", "pill-ok", "pill-warn");
  if (status.relayStatus === "connected") {
    pill.textContent = "Relay";
    pill.classList.add("pill-ok");
  } else if (status.relayStatus === "throttled") {
    pill.textContent = "Throttled";
    pill.classList.add("pill-warn");
  } else if (status.relayStatus === "connecting") {
    pill.textContent = "Connecting";
    pill.classList.add("pill-warn");
  } else {
    pill.textContent = "Offline";
    pill.classList.add("pill-muted");
  }
}

export function renderTemplates(templates: TemplateInfo[]): void {
  const sel = el<HTMLSelectElement>("item-template");
  sel.replaceChildren();
  for (const t of templates) {
    const opt = document.createElement("option");
    opt.value = t.id;
    opt.textContent = t.name;
    sel.appendChild(opt);
  }
}

let toastTimer: number | null = null;

export function showToast(msg: string, isError = false): void {
  const node = el("toast");
  node.textContent = msg;
  node.classList.remove("hidden", "toast-ok", "toast-err");
  node.classList.add(isError ? "toast-err" : "toast-ok");
  if (toastTimer !== null) window.clearTimeout(toastTimer);
  toastTimer = window.setTimeout(() => node.classList.add("hidden"), 3000);
}

function buildItemMain(item: VaultItemOverview): HTMLDivElement {
  const main = document.createElement("div");
  main.className = "item-main";
  const title = document.createElement("div");
  title.className = "item-title";
  title.textContent = item.title;
  const sub = document.createElement("div");
  sub.className = "item-sub";
  sub.textContent = item.username || item.url || "No subtitle";
  main.append(title, sub);
  return main;
}

function buildItemRow(
  item: VaultItemOverview,
  onOpen: (id: string) => void,
  onFill?: (id: string) => void,
): HTMLElement {
  if (onFill) {
    const row = document.createElement("div");
    row.className = "item-row item-row-suggested";
    const hit = document.createElement("button");
    hit.type = "button";
    hit.className = "item-hit";
    hit.addEventListener("click", () => onOpen(item.id));
    hit.appendChild(buildItemMain(item));
    const fill = document.createElement("button");
    fill.type = "button";
    fill.className = "btn btn-xs btn-primary item-fill";
    fill.textContent = "Fill";
    fill.addEventListener("click", () => onFill(item.id));
    row.append(hit, fill);
    return row;
  }
  const btn = document.createElement("button");
  btn.type = "button";
  btn.className = "item-row";
  btn.addEventListener("click", () => onOpen(item.id));
  const badge = document.createElement("span");
  badge.className = "badge";
  badge.textContent = item.template;
  btn.append(buildItemMain(item), badge);
  return btn;
}

function addSectionLabel(list: HTMLElement, text: string): void {
  const label = document.createElement("div");
  label.className = "list-section-label";
  label.textContent = text;
  list.appendChild(label);
}

export function renderItems(
  items: VaultItemOverview[],
  onOpen: (id: string) => void,
  onFill?: (id: string) => void,
  tabOrigin?: string | null,
): void {
  const list = el("items-list");
  list.replaceChildren();
  if (items.length === 0) {
    const empty = document.createElement("div");
    empty.className = "empty";
    empty.textContent = "No items yet. Click + New to add one.";
    list.appendChild(empty);
    return;
  }
  const { suggested, others } = tabOrigin ? sortItemsForOrigin(items, tabOrigin) : { suggested: [], others: items };
  if (suggested.length > 0) {
    addSectionLabel(list, "Suggested");
    for (const item of suggested) list.appendChild(buildItemRow(item, onOpen, onFill));
    if (others.length > 0) addSectionLabel(list, "Other Items");
  }
  for (const item of others) list.appendChild(buildItemRow(item, onOpen));
}

export function renderDetail(detail: ItemDetail, passwordVisible: boolean): void {
  el("detail-title").textContent = detail.title;
  el("detail-template").textContent = detail.template;
  el("detail-username").textContent = detail.username || "—";
  el("detail-password").textContent = detail.password
    ? passwordVisible ? detail.password : "••••••••••••"
    : "—";
  el("btn-toggle-pw").textContent = passwordVisible ? "Hide" : "Show";
  el("detail-url").textContent = detail.url || "—";
  el("detail-notes").textContent = detail.notes || "—";
  const tagsEl = el("detail-tags");
  tagsEl.replaceChildren();
  if (detail.tags.length === 0) {
    const none = document.createElement("span");
    none.className = "muted";
    none.textContent = "—";
    tagsEl.appendChild(none);
    return;
  }
  for (const tag of detail.tags) {
    const chip = document.createElement("span");
    chip.className = "badge";
    chip.textContent = tag;
    tagsEl.appendChild(chip);
  }
}

export function renderDevices(status: ExtensionStatus, onRemove: (id: string) => void): void {
  el("this-device-id").textContent = status.deviceId ?? "—";
  el("relay-peers-badge").textContent = `${status.peers.length} peers`;
  const list = el("devices-list");
  list.replaceChildren();
  if (status.pairedDevices.length === 0) {
    const empty = document.createElement("div");
    empty.className = "empty";
    empty.textContent = "No paired devices yet.";
    list.appendChild(empty);
    return;
  }
  for (const dev of status.pairedDevices) {
    const card = document.createElement("div");
    card.className = "card row between";
    const info = document.createElement("div");
    info.className = "item-main";
    const name = document.createElement("div");
    name.className = "item-title";
    name.textContent = dev.label;
    const sub = document.createElement("div");
    sub.className = "item-sub mono";
    sub.textContent = dev.confirmHex
      ? `room ${dev.roomIdHex.slice(0, 8)} · sas ${dev.confirmHex.slice(0, 8)}`
      : `room ${dev.roomIdHex.slice(0, 12)}…`;
    info.append(name, sub);
    const rm = document.createElement("button");
    rm.type = "button";
    rm.className = "btn btn-xs btn-ghost";
    rm.textContent = "Remove";
    rm.addEventListener("click", () => onRemove(dev.id));
    card.append(info, rm);
    list.appendChild(card);
  }
}

export function renderActivity(status: ExtensionStatus): void {
  const list = el("activity-list");
  list.replaceChildren();
  if (status.activity.length === 0) {
    const empty = document.createElement("div");
    empty.className = "empty";
    empty.textContent = "No activity recorded yet.";
    list.appendChild(empty);
    return;
  }
  for (const entry of status.activity) {
    const row = document.createElement("div");
    row.className = "activity-row";
    const meta = document.createElement("div");
    meta.className = "activity-meta";
    const kind = document.createElement("span");
    kind.textContent = entry.kind.toUpperCase();
    const ts = document.createElement("span");
    ts.textContent = new Date(entry.ts).toLocaleTimeString();
    meta.append(kind, ts);
    const detail = document.createElement("div");
    detail.textContent = entry.detail;
    row.append(meta, detail);
    list.appendChild(row);
  }
}

export function renderSettings(status: ExtensionStatus): void {
  const active = typeof document !== "undefined" ? document.activeElement : null;
  const nameInput = el<HTMLInputElement>("set-vault-name");
  const relayInput = el<HTMLInputElement>("set-relay-url");
  if (active !== nameInput) nameInput.value = status.vaultName;
  if (active !== relayInput) relayInput.value = status.relayUrl;
  el("btn-relay-toggle").textContent =
    status.relayStatus === "connected" || status.relayStatus === "connecting" ? "Disconnect" : "Connect";
}