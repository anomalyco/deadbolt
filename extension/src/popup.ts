/// Deadbolt MV3 popup controller.
/// Zero `eval`, zero inline scripts, zero `innerHTML` with untrusted data.

import type { ExtensionStatus, PopupRequest, VaultItemOverview } from "./sw";

interface TemplateInfo {
  id: string;
  name: string;
}

interface ItemDetail {
  id: string;
  title: string;
  username: string;
  password: string;
  url: string;
  notes: string;
  template: string;
  tags: string[];
}

function el<T extends HTMLElement>(id: string): T {
  const node = document.getElementById(id);
  if (!node) throw new Error(`missing element #${id}`);
  return node as T;
}

async function send<T extends { ok: boolean; error?: string }>(req: PopupRequest): Promise<T> {
  return (await chrome.runtime.sendMessage(req)) as T;
}

let status: ExtensionStatus | null = null;
let templates: TemplateInfo[] = [{ id: "login", name: "Login" }];
let activeDetail: ItemDetail | null = null;
let passwordVisible = false;
let toastTimer: number | null = null;
let searchTimer: number | null = null;

function showToast(msg: string, isError = false): void {
  const node = el("toast");
  node.textContent = msg;
  node.classList.remove("hidden", "toast-ok", "toast-err");
  node.classList.add(isError ? "toast-err" : "toast-ok");
  if (toastTimer !== null) window.clearTimeout(toastTimer);
  toastTimer = window.setTimeout(() => node.classList.add("hidden"), 3000);
}

async function copyText(text: string, label: string): Promise<void> {
  try {
    await navigator.clipboard.writeText(text);
    showToast(`${label} copied`);
  } catch {
    showToast("Clipboard permission denied", true);
  }
}

function showScreen(name: "init" | "kit" | "unlock" | "main"): void {
  el("screen-init").classList.toggle("hidden", name !== "init");
  el("screen-kit").classList.toggle("hidden", name !== "kit");
  el("screen-unlock").classList.toggle("hidden", name !== "unlock");
  el("screen-main").classList.toggle("hidden", name !== "main");
  el("btn-lock").classList.toggle("hidden", name !== "main");
}

function showTab(name: "items" | "devices" | "activity" | "settings"): void {
  for (const btn of document.querySelectorAll<HTMLButtonElement>(".tab")) {
    btn.classList.toggle("active", btn.dataset.tab === name);
  }
  el("tab-items").classList.toggle("hidden", name !== "items");
  el("tab-devices").classList.toggle("hidden", name !== "devices");
  el("tab-activity").classList.toggle("hidden", name !== "activity");
  el("tab-settings").classList.toggle("hidden", name !== "settings");
}

function showItemsView(view: "list" | "detail" | "form"): void {
  el("items-list-view").classList.toggle("hidden", view !== "list");
  el("item-detail-view").classList.toggle("hidden", view !== "detail");
  el("item-form-view").classList.toggle("hidden", view !== "form");
}

function renderHeader(): void {
  if (!status) return;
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

function renderTemplates(): void {
  const sel = el<HTMLSelectElement>("item-template");
  sel.replaceChildren();
  for (const t of templates) {
    const opt = document.createElement("option");
    opt.value = t.id;
    opt.textContent = t.name;
    sel.appendChild(opt);
  }
}

function renderItems(items: VaultItemOverview[]): void {
  const list = el("items-list");
  list.replaceChildren();
  if (items.length === 0) {
    const empty = document.createElement("div");
    empty.className = "empty";
    empty.textContent = "No items yet. Click + New to add one.";
    list.appendChild(empty);
    return;
  }
  for (const item of items) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "item-row";
    btn.addEventListener("click", () => void openItem(item.id));

    const main = document.createElement("div");
    main.className = "item-main";
    const title = document.createElement("div");
    title.className = "item-title";
    title.textContent = item.title;
    const sub = document.createElement("div");
    sub.className = "item-sub";
    sub.textContent = item.username || item.url || "No subtitle";
    main.append(title, sub);

    const badge = document.createElement("span");
    badge.className = "badge";
    badge.textContent = item.template;

    btn.append(main, badge);
    list.appendChild(btn);
  }
}

function renderDetail(): void {
  if (!activeDetail) return;
  el("detail-title").textContent = activeDetail.title;
  el("detail-template").textContent = activeDetail.template;
  el("detail-username").textContent = activeDetail.username || "—";
  el("detail-password").textContent = activeDetail.password
    ? passwordVisible
      ? activeDetail.password
      : "••••••••••••"
    : "—";
  el("btn-toggle-pw").textContent = passwordVisible ? "Hide" : "Show";
  el("detail-url").textContent = activeDetail.url || "—";
  el("detail-notes").textContent = activeDetail.notes || "—";

  const tagsEl = el("detail-tags");
  tagsEl.replaceChildren();
  if (activeDetail.tags.length === 0) {
    const none = document.createElement("span");
    none.className = "muted";
    none.textContent = "—";
    tagsEl.appendChild(none);
  } else {
    for (const tag of activeDetail.tags) {
      const chip = document.createElement("span");
      chip.className = "badge";
      chip.textContent = tag;
      tagsEl.appendChild(chip);
    }
  }
}

function renderDevices(): void {
  if (!status) return;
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
    sub.textContent = `room ${dev.roomIdHex.slice(0, 12)}…`;
    info.append(name, sub);

    const rm = document.createElement("button");
    rm.type = "button";
    rm.className = "btn btn-xs btn-ghost";
    rm.textContent = "Remove";
    rm.addEventListener("click", async () => {
      const res = await send({ type: "device_remove", id: dev.id });
      if (!res.ok) return showToast(res.error ?? "Failed", true);
      await refreshStatus();
    });
    card.append(info, rm);
    list.appendChild(card);
  }
}

function renderActivity(): void {
  if (!status) return;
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

function renderSettings(): void {
  if (!status) return;
  el<HTMLInputElement>("set-vault-name").value = status.vaultName;
  el<HTMLInputElement>("set-relay-url").value = status.relayUrl;
  el("btn-relay-toggle").textContent =
    status.relayStatus === "connected" || status.relayStatus === "connecting"
      ? "Disconnect"
      : "Connect";
}

async function refreshItems(): Promise<void> {
  const query = el<HTMLInputElement>("search-input").value;
  const res = await send<{ ok: boolean; error?: string; items?: VaultItemOverview[] }>({
    type: "list",
    query,
  });
  if (!res.ok) return showToast(res.error ?? "Failed to load items", true);
  renderItems(res.items ?? []);
}

async function refreshStatus(switchScreen = false): Promise<void> {
  const res = await send<ExtensionStatus | { ok: false; error: string }>({ type: "status" });
  if (!res.ok) return showToast(res.error ?? "Status error", true);
  status = res;
  renderHeader();
  renderDevices();
  renderActivity();
  renderSettings();
  if (switchScreen) {
    if (!status.initialized && !status.hasPendingImport) showScreen("init");
    else if (!status.unlocked) showScreen("unlock");
    else {
      showScreen("main");
      showItemsView("list");
      await refreshItems();
    }
  }
}

async function openItem(id: string): Promise<void> {
  const res = await send<{ ok: boolean; error?: string } & Partial<ItemDetail>>({ type: "get", id });
  if (!res.ok || !res.id) return showToast(res.error ?? "Item not found", true);
  activeDetail = {
    id: res.id,
    title: res.title ?? "",
    username: res.username ?? "",
    password: res.password ?? "",
    url: res.url ?? "",
    notes: res.notes ?? "",
    template: res.template ?? "login",
    tags: res.tags ?? [],
  };
  passwordVisible = false;
  renderDetail();
  showItemsView("detail");
}

function openForm(existing?: ItemDetail): void {
  el("item-form-heading").textContent = existing ? "Edit Item" : "New Item";
  el<HTMLInputElement>("item-id").value = existing?.id ?? "";
  el<HTMLSelectElement>("item-template").value = existing?.template ?? "login";
  el<HTMLInputElement>("item-title").value = existing?.title ?? "";
  el<HTMLInputElement>("item-username").value = existing?.username ?? "";
  el<HTMLInputElement>("item-password").value = existing?.password ?? "";
  el<HTMLInputElement>("item-url").value = existing?.url ?? "";
  el<HTMLInputElement>("item-tags").value = existing?.tags.join(", ") ?? "";
  el<HTMLTextAreaElement>("item-notes").value = existing?.notes ?? "";
  showItemsView("form");
}

function wireEvents(): void {
  for (const btn of document.querySelectorAll<HTMLButtonElement>(".tab")) {
    btn.addEventListener("click", () => {
      const tab = btn.dataset.tab as "items" | "devices" | "activity" | "settings";
      showTab(tab);
      void refreshStatus();
    });
  }

  el("btn-lock").addEventListener("click", async () => {
    activeDetail = null;
    await send({ type: "lock" });
    await refreshStatus(true);
  });

  el<HTMLFormElement>("form-init").addEventListener("submit", async (e) => {
    e.preventDefault();
    const btn = el<HTMLButtonElement>("btn-init-submit");
    btn.disabled = true;
    btn.textContent = "Deriving keys…";
    try {
      const pwInput = el<HTMLInputElement>("init-password");
      const res = await send<{
        ok: boolean;
        error?: string;
        secret_key?: string;
        recovery_key_id?: string;
        recovery_words?: string;
      }>({
        type: "init",
        vaultName: el<HTMLInputElement>("init-name").value,
        password: pwInput.value,
        relayUrl: el<HTMLInputElement>("init-relay").value,
      });
      pwInput.value = "";
      if (!res.ok) return showToast(res.error ?? "Create failed", true);
      el("kit-secret-key").textContent = res.secret_key ?? "";
      el("kit-rkid").textContent = res.recovery_key_id ?? "";
      el("kit-words").textContent = res.recovery_words ?? "";
      await refreshStatus();
      showScreen("kit");
    } finally {
      btn.disabled = false;
      btn.textContent = "Create Vault";
    }
  });

  el("btn-copy-sk").addEventListener("click", () =>
    void copyText(el("kit-secret-key").textContent ?? "", "Secret key"),
  );
  el("btn-copy-rkid").addEventListener("click", () =>
    void copyText(el("kit-rkid").textContent ?? "", "Recovery key ID"),
  );
  el("btn-copy-words").addEventListener("click", () =>
    void copyText(el("kit-words").textContent ?? "", "Recovery symbols"),
  );
  el("btn-kit-done").addEventListener("click", async () => {
    el("kit-secret-key").textContent = "";
    el("kit-rkid").textContent = "";
    el("kit-words").textContent = "";
    showScreen("main");
    showTab("items");
    showItemsView("list");
    await refreshItems();
  });

  el<HTMLFormElement>("form-unlock").addEventListener("submit", async (e) => {
    e.preventDefault();
    const btn = el<HTMLButtonElement>("btn-unlock-submit");
    btn.disabled = true;
    btn.textContent = "Unlocking…";
    try {
      const pw = el<HTMLInputElement>("unlock-password");
      const sk = el<HTMLInputElement>("unlock-secret-key");
      const res = await send({ type: "unlock", password: pw.value, secretKey: sk.value });
      pw.value = "";
      sk.value = "";
      if (!res.ok) return showToast(res.error ?? "Unlock failed", true);
      await refreshStatus(true);
    } finally {
      btn.disabled = false;
      btn.textContent = "Unlock";
    }
  });

  const wireImport = (formId: string, boxId: string) => {
    el<HTMLFormElement>(formId).addEventListener("submit", async (e) => {
      e.preventDefault();
      const box = el<HTMLTextAreaElement>(boxId);
      const res = await send<{ ok: boolean; error?: string; pending?: boolean }>({
        type: "import_blob",
        stateBlob: box.value,
      });
      if (!res.ok) return showToast(res.error ?? "Import failed", true);
      box.value = "";
      showToast(res.pending ? "Snapshot staged — unlock to verify" : "Snapshot imported");
      await refreshStatus(true);
    });
  };
  wireImport("form-import-init", "import-init-blob");
  wireImport("form-import-unlock", "import-unlock-blob");

  el("search-input").addEventListener("input", () => {
    if (searchTimer !== null) window.clearTimeout(searchTimer);
    searchTimer = window.setTimeout(() => void refreshItems(), 180);
  });
  el("btn-new-item").addEventListener("click", () => openForm());
  el("btn-form-cancel").addEventListener("click", () => showItemsView("list"));
  el("btn-detail-back").addEventListener("click", () => {
    activeDetail = null;
    passwordVisible = false;
    showItemsView("list");
  });
  el("btn-detail-edit").addEventListener("click", () => {
    if (activeDetail) openForm(activeDetail);
  });
  el("btn-detail-delete").addEventListener("click", async () => {
    if (!activeDetail) return;
    const res = await send({ type: "delete", id: activeDetail.id });
    if (!res.ok) return showToast(res.error ?? "Delete failed", true);
    activeDetail = null;
    showToast("Item deleted");
    showItemsView("list");
    await refreshItems();
    await refreshStatus();
  });
  el("btn-copy-user").addEventListener("click", () => {
    if (activeDetail?.username) void copyText(activeDetail.username, "Username");
  });
  el("btn-toggle-pw").addEventListener("click", () => {
    passwordVisible = !passwordVisible;
    renderDetail();
  });
  el("btn-copy-pw").addEventListener("click", () => {
    if (activeDetail?.password) void copyText(activeDetail.password, "Password");
  });

  el<HTMLFormElement>("item-form-view").addEventListener("submit", async (e) => {
    e.preventDefault();
    const id = el<HTMLInputElement>("item-id").value;
    const tags = el<HTMLInputElement>("item-tags")
      .value.split(",")
      .map((t) => t.trim())
      .filter(Boolean);
    const common = {
      title: el<HTMLInputElement>("item-title").value,
      username: el<HTMLInputElement>("item-username").value,
      passwordVal: el<HTMLInputElement>("item-password").value,
      url: el<HTMLInputElement>("item-url").value,
      notes: el<HTMLTextAreaElement>("item-notes").value,
      template: el<HTMLSelectElement>("item-template").value,
      tags,
    };
    const res = id
      ? await send({ type: "edit", id, ...common })
      : await send({ type: "add", ...common });
    if (!res.ok) return showToast(res.error ?? "Save failed", true);
    el<HTMLInputElement>("item-password").value = "";
    showToast(id ? "Item updated" : "Item added");
    showItemsView("list");
    await refreshItems();
    await refreshStatus();
  });

  el<HTMLFormElement>("form-pair").addEventListener("submit", async (e) => {
    e.preventDefault();
    const uriBox = el<HTMLTextAreaElement>("pair-uri");
    const labelBox = el<HTMLInputElement>("pair-label");
    const res = await send({ type: "pair_parse", uri: uriBox.value, label: labelBox.value });
    if (!res.ok) return showToast(res.error ?? "Invalid pairing URI", true);
    uriBox.value = "";
    labelBox.value = "";
    showToast("Pairing URI verified");
    await refreshStatus();
  });

  el<HTMLFormElement>("form-settings").addEventListener("submit", async (e) => {
    e.preventDefault();
    const res = await send({
      type: "settings_save",
      vaultName: el<HTMLInputElement>("set-vault-name").value,
      relayUrl: el<HTMLInputElement>("set-relay-url").value,
    });
    if (!res.ok) return showToast(res.error ?? "Save failed", true);
    showToast("Settings saved");
    await refreshStatus();
  });

  el("btn-relay-toggle").addEventListener("click", async () => {
    const active = status?.relayStatus === "connected" || status?.relayStatus === "connecting";
    const res = await send({ type: active ? "relay_disconnect" : "relay_connect" });
    if (!res.ok) return showToast(res.error ?? "Relay error", true);
    await refreshStatus();
  });

  el<HTMLFormElement>("form-verify-rec").addEventListener("submit", async (e) => {
    e.preventDefault();
    const res = await send<{ ok: boolean; error?: string; corrected?: number }>({
      type: "recover_verify",
      keyIdHex: el<HTMLInputElement>("rec-key-id").value,
      words: el<HTMLTextAreaElement>("rec-words").value,
    });
    if (!res.ok) return showToast(res.error ?? "Verification failed", true);
    showToast(`Recovery valid (corrected: ${res.corrected ?? 0})`);
  });

  el("btn-selftest").addEventListener("click", async () => {
    const res = await send<{ ok: boolean; error?: string; passed?: boolean }>({ type: "selftest" });
    if (!res.ok || !res.passed) return showToast(res.error ?? "Self-test failed", true);
    showToast("WASM crypto self-test passed");
  });

  el("btn-export-blob").addEventListener("click", async () => {
    const res = await send<{ ok: boolean; error?: string; stateBlob?: string }>({
      type: "export_blob",
    });
    if (!res.ok || !res.stateBlob) return showToast(res.error ?? "Export failed", true);
    await copyText(res.stateBlob, "Encrypted snapshot");
  });

  const doReset = async () => {
    await send({ type: "reset_vault" });
    activeDetail = null;
    showToast("Local vault cleared");
    await refreshStatus(true);
  };
  el("btn-reset-unlock").addEventListener("click", () => void doReset());
  el("btn-reset-main").addEventListener("click", () => void doReset());
}

async function boot(): Promise<void> {
  wireEvents();
  const tplRes = await send<{ ok: boolean; templates?: TemplateInfo[] }>({ type: "templates" });
  if (tplRes.ok && tplRes.templates && tplRes.templates.length > 0) {
    templates = tplRes.templates;
  }
  renderTemplates();
  await refreshStatus(true);
}

void boot();
