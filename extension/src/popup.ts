/// Deadbolt MV3 popup controller.
/// Zero `eval`, zero inline scripts, zero `innerHTML` with untrusted data.

import type { ApprovalOutcome, ExtensionStatus, FillResult, PopupRequest, SyncResult, VaultItemOverview } from "./types";
import {
  el, extractTotpUri, formatSyncStatus, formatTotpCode, renderActivity, renderDetail, renderDevices,
  renderHeader, renderItems, renderSettings, renderTemplates, renderTotp, showItemsView, showScreen, showTab, showToast,
  type ItemDetail, type TemplateInfo,
} from "./popup_views";

async function send<T extends { ok: boolean; error?: string }>(req: PopupRequest): Promise<T> {
  return (await chrome.runtime.sendMessage(req)) as T;
}

const val = (id: string): string => (el<HTMLInputElement | HTMLTextAreaElement>(id)).value;
const setVal = (id: string, v: string): void => { (el<HTMLInputElement | HTMLTextAreaElement>(id)).value = v; };

let status: ExtensionStatus | null = null;
let templates: TemplateInfo[] = [{ id: "login", name: "Login" }];
let activeDetail: ItemDetail | null = null;
let passwordVisible = false;
let activeTabOrigin: string | null = null;
let searchTimer: number | null = null;
let totpTimer: number | null = null;
let activeTotpUri: string | null = null;
let activeTotpCode = "";
let detailGen = 0;

async function fillItem(id: string): Promise<void> {
  const res = await send<{ ok: boolean; error?: string } & Partial<FillResult>>({ type: "fill_active_tab", id });
  if (!res.ok) return showToast(res.error ?? "Autofill failed", true);
  if (!res.filledPassword && !res.filledUsername) return showToast("No visible login fields found", true);
  showToast("Filled active tab");
}

async function copyText(text: string, label: string): Promise<void> {
  try {
    await navigator.clipboard.writeText(text);
    showToast(`${label} copied`);
  } catch {
    showToast("Clipboard permission denied", true);
  }
}

function stopTotp(): void {
  if (totpTimer !== null) {
    window.clearInterval(totpTimer);
    totpTimer = null;
  }
  activeTotpUri = null;
  activeTotpCode = "";
  renderTotp(null, null);
}

const clearForm = (): void => {
  for (const id of ["item-id", "item-title", "item-username", "item-password", "item-url", "item-tags", "item-notes"]) {
    setVal(id, "");
  }
};

const clearDetail = (): void => {
  detailGen += 1;
  activeDetail = null;
  passwordVisible = false;
  stopTotp();
  clearForm();
};

async function refreshTotp(uri: string, gen: number): Promise<void> {
  const res = await send<{ ok: boolean; code?: string; remaining_secs?: number }>({
    type: "totp_from_uri", uri, unixSecs: Math.floor(Date.now() / 1000),
  });
  if (activeTotpUri !== uri || gen !== detailGen || !status?.unlocked) return;
  if (!res.ok || !res.code) {
    activeTotpCode = "";
    renderTotp("invalid", null);
    return;
  }
  activeTotpCode = res.code;
  renderTotp(formatTotpCode(res.code), res.remaining_secs ?? 0);
}

function startTotp(detail: ItemDetail): void {
  stopTotp();
  const uri = extractTotpUri(detail);
  if (!uri) return;
  const gen = detailGen;
  activeTotpUri = uri;
  void refreshTotp(uri, gen);
  totpTimer = window.setInterval(() => void refreshTotp(uri, gen), 1000);
}

async function refreshItems(): Promise<void> {
  const res = await send<{ ok: boolean; error?: string; items?: VaultItemOverview[] }>({
    type: "list", query: val("search-input"),
  });
  if (!res.ok) return showToast(res.error ?? "Failed to load items", true);
  renderItems(res.items ?? [], (id) => void openItem(id), (id) => void fillItem(id), activeTabOrigin);
}

async function refreshStatus(switchScreen = false): Promise<void> {
  const res = await send<ExtensionStatus | { ok: false; error: string }>({ type: "status" });
  if (!res.ok) return showToast(res.error ?? "Status error", true);
  status = res;
  renderHeader(status);
  renderDevices(status, (id) => {
    void send({ type: "device_remove", id }).then(async (r) => {
      if (!r.ok) return showToast(r.error ?? "Failed", true);
      await refreshStatus();
    });
  });
  renderActivity(status);
  renderSettings(status);
  if (!status.unlocked) clearDetail();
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
  const gen = ++detailGen;
  const res = await send<{ ok: boolean; error?: string } & Partial<ItemDetail>>({ type: "get", id });
  if (gen !== detailGen || !status?.unlocked) return;
  if (!res.ok || !res.id) return showToast(res.error ?? "Item not found", true);
  activeDetail = {
    id: res.id, title: res.title ?? "", username: res.username ?? "", password: res.password ?? "",
    url: res.url ?? "", notes: res.notes ?? "", template: res.template ?? "login", tags: res.tags ?? [],
    ...(res.totp ? { totp: res.totp } : {}), ...(res.otpauth ? { otpauth: res.otpauth } : {}),
  };
  passwordVisible = false;
  renderDetail(activeDetail, passwordVisible);
  startTotp(activeDetail);
  showItemsView("detail");
}

function openForm(existing?: ItemDetail): void {
  clearDetail();
  el("item-form-heading").textContent = existing ? "Edit Item" : "New Item";
  setVal("item-id", existing?.id ?? "");
  el<HTMLSelectElement>("item-template").value = existing?.template ?? "login";
  setVal("item-title", existing?.title ?? "");
  setVal("item-username", existing?.username ?? "");
  setVal("item-password", existing?.password ?? "");
  setVal("item-url", existing?.url ?? "");
  setVal("item-tags", existing?.tags.join(", ") ?? "");
  setVal("item-notes", existing?.notes ?? "");
  showItemsView("form");
}

function wireAskForm(prefix: string): void {
  el<HTMLFormElement>(`form-ask-${prefix}`).addEventListener("submit", async (e) => {
    e.preventDefault();
    const res = await send<{ ok: boolean; error?: string; outcome?: ApprovalOutcome }>({
      type: "ask_device",
      peerIdHex: val(`ask-${prefix}-peer`),
      vaultIdHex: val(`ask-${prefix}-vault`) || status?.vaultId || "",
      requesterDeviceIdHex: val(`ask-${prefix}-dev`) || status?.deviceId || "",
      approverKemPkHex: val(`ask-${prefix}-kem`),
      approverEdPkHex: val(`ask-${prefix}-ed`),
      query: val(`ask-${prefix}-query`),
      reason: val(`ask-${prefix}-reason`),
    });
    if (!res.ok || !res.outcome) return showToast(res.error ?? "Ask request failed", true);
    if (res.outcome.kind === "deny") {
      showToast(`Denied: ${res.outcome.reason || "rejected"}`, true);
    } else {
      showToast(`Approved: ${res.outcome.grant.title} (${res.outcome.grant.fields.length} fields)`);
    }
    await refreshStatus();
  });
}

function wireEvents(): void {
  const onHide = (): void => { detailGen += 1; stopTotp(); };
  window.addEventListener("pagehide", onHide);
  window.addEventListener("unload", onHide);
  if (typeof chrome !== "undefined") chrome.runtime?.onMessage?.addListener((msg) => {
    if ((msg as { type?: unknown } | null)?.type !== "vault_changed") return;
    if (activeDetail) showItemsView("list");
    clearDetail();
    if (status?.unlocked) void refreshItems();
  });
  for (const btn of document.querySelectorAll<HTMLButtonElement>(".tab")) {
    btn.addEventListener("click", () => {
      detailGen += 1;
      if (btn.dataset.tab !== "items") stopTotp(); else if (activeDetail) startTotp(activeDetail);
      showTab(btn.dataset.tab as "items" | "devices" | "activity" | "settings");
      void refreshStatus();
    });
  }

  el("btn-lock").addEventListener("click", async () => {
    clearDetail();
    await send({ type: "lock" });
    await refreshStatus(true);
  });

  el<HTMLFormElement>("form-init").addEventListener("submit", async (e) => {
    e.preventDefault();
    const btn = el<HTMLButtonElement>("btn-init-submit");
    btn.disabled = true;
    btn.textContent = "Deriving keys…";
    try {
      const res = await send<{
        ok: boolean; error?: string; secret_key?: string; recovery_key_id?: string; recovery_words?: string;
      }>({ type: "init", vaultName: val("init-name"), password: val("init-password"), relayUrl: val("init-relay") });
      setVal("init-password", "");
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

  el("btn-copy-sk").addEventListener("click", () => void copyText(el("kit-secret-key").textContent ?? "", "Secret key"));
  el("btn-copy-rkid").addEventListener("click", () => void copyText(el("kit-rkid").textContent ?? "", "Recovery key ID"));
  el("btn-copy-words").addEventListener("click", () => void copyText(el("kit-words").textContent ?? "", "Recovery symbols"));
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
      const res = await send({ type: "unlock", password: val("unlock-password"), secretKey: val("unlock-secret-key") });
      setVal("unlock-password", "");
      setVal("unlock-secret-key", "");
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
      const res = await send<{ ok: boolean; error?: string; pending?: boolean }>({
        type: "import_blob", stateBlob: val(boxId),
      });
      if (!res.ok) return showToast(res.error ?? "Import failed", true);
      setVal(boxId, "");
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
  el("btn-form-cancel").addEventListener("click", () => { clearForm(); showItemsView("list"); });
  el("btn-detail-back").addEventListener("click", () => {
    clearDetail();
    showItemsView("list");
  });
  el("btn-detail-fill").addEventListener("click", () => { if (activeDetail) void fillItem(activeDetail.id); });
  el("btn-detail-edit").addEventListener("click", () => { if (activeDetail) openForm(activeDetail); });
  el("btn-detail-delete").addEventListener("click", async () => {
    if (!activeDetail) return;
    const res = await send({ type: "delete", id: activeDetail.id });
    if (!res.ok) return showToast(res.error ?? "Delete failed", true);
    clearDetail();
    showToast("Item deleted");
    showItemsView("list");
    await refreshItems();
    await refreshStatus();
  });
  el("btn-copy-user").addEventListener("click", () => { if (activeDetail?.username) void copyText(activeDetail.username, "Username"); });
  el("btn-toggle-pw").addEventListener("click", () => {
    passwordVisible = !passwordVisible;
    if (activeDetail) renderDetail(activeDetail, passwordVisible);
  });
  el("btn-copy-pw").addEventListener("click", () => { if (activeDetail?.password) void copyText(activeDetail.password, "Password"); });
  el("btn-copy-totp").addEventListener("click", () => { if (activeTotpCode) void copyText(activeTotpCode, "TOTP code"); });
  el("btn-gen-pw").addEventListener("click", async () => {
    const res = await send<{ ok: boolean; error?: string; password?: string }>({ type: "gen_password" });
    if (!res.ok || !res.password) return showToast(res.error ?? "Generate failed", true);
    setVal("item-password", res.password);
    showToast("Password generated");
  });

  el<HTMLFormElement>("item-form-view").addEventListener("submit", async (e) => {
    e.preventDefault();
    const id = val("item-id");
    const tags = val("item-tags").split(",").map((t) => t.trim()).filter(Boolean);
    const common = {
      title: val("item-title"), username: val("item-username"), passwordVal: val("item-password"),
      url: val("item-url"), notes: val("item-notes"), template: el<HTMLSelectElement>("item-template").value, tags,
    };
    const res = id ? await send({ type: "edit", id, ...common }) : await send({ type: "add", ...common });
    if (!res.ok) return showToast(res.error ?? "Save failed", true);
    setVal("item-password", "");
    clearForm();
    showToast(id ? "Item updated" : "Item added");
    showItemsView("list");
    await refreshItems();
    await refreshStatus();
  });

  el<HTMLFormElement>("form-pair").addEventListener("submit", async (e) => {
    e.preventDefault();
    const res = await send({ type: "pair_parse", uri: val("pair-uri"), label: val("pair-label") });
    if (!res.ok) return showToast(res.error ?? "Invalid pairing URI", true);
    setVal("pair-uri", "");
    setVal("pair-label", "");
    showToast("Pairing URI verified");
    await refreshStatus();
  });

  el<HTMLFormElement>("form-pair-code").addEventListener("submit", async (e) => {
    e.preventDefault();
    const res = await send<{ ok: boolean; error?: string; confirmHex?: string }>({
      type: "pair_code", code: val("pair-code"), peerIdHex: val("pair-code-peer"), label: val("pair-code-label"),
    });
    if (!res.ok) return showToast(res.error ?? "Code pairing failed", true);
    setVal("pair-code", "");
    setVal("pair-code-label", "");
    showToast(`Paired (SAS ${(res.confirmHex ?? "").slice(0, 8)})`);
    await refreshStatus();
  });

  el("btn-sync-now").addEventListener("click", async () => {
    let res: { ok: boolean; error?: string } & Partial<SyncResult>;
    try { res = await send({ type: "sync_now" }); } finally { clearDetail(); showItemsView("list"); }
    if (!res.ok) showToast(res.error ?? "Sync failed", true);
    else showToast(formatSyncStatus({
      weWant: res.weWant ?? 0, peerMissing: res.peerMissing ?? 0,
      fetched: res.fetched ?? 0, pushed: res.pushed ?? 0,
      added: res.added ?? 0, updated: res.updated ?? 0, skipped: res.skipped ?? 0,
      rounds: res.rounds ?? 1, transferred: true,
    }));
    await refreshStatus();
    if (status?.unlocked) await refreshItems();
  });

  wireAskForm("locked");
  wireAskForm("dev");

  el<HTMLFormElement>("form-settings").addEventListener("submit", async (e) => {
    e.preventDefault();
    const res = await send({ type: "settings_save", vaultName: val("set-vault-name"), relayUrl: val("set-relay-url") });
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
      type: "recover_verify", keyIdHex: val("rec-key-id"), words: val("rec-words"),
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
    const res = await send<{ ok: boolean; error?: string; stateBlob?: string }>({ type: "export_blob" });
    if (!res.ok || !res.stateBlob) return showToast(res.error ?? "Export failed", true);
    await copyText(res.stateBlob, "Encrypted snapshot");
  });

  const doReset = async () => {
    await send({ type: "reset_vault" });
    clearDetail();
    showToast("Local vault cleared");
    await refreshStatus(true);
  };
  el("btn-reset-unlock").addEventListener("click", () => void doReset());
  el("btn-reset-main").addEventListener("click", () => void doReset());
}

async function boot(): Promise<void> {
  wireEvents();
  const [tplRes, tabRes] = await Promise.all([
    send<{ ok: boolean; templates?: TemplateInfo[] }>({ type: "templates" }),
    send<{ ok: boolean; origin?: string | null }>({ type: "get_active_tab_origin" }),
  ]);
  activeTabOrigin = tabRes.ok ? (tabRes.origin ?? null) : null;
  if (tplRes.ok && tplRes.templates && tplRes.templates.length > 0) templates = tplRes.templates;
  renderTemplates(templates);
  await refreshStatus(true);
}

void boot();