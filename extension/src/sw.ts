/// Standalone Chromium MV3 service worker (zero `nativeMessaging`).
/// Thin message router wiring `VaultManager`, `RelayClient`, `SyncCoordinator`,
/// `chrome.alarms` wake/reconnect, and on-demand `fill_active_tab` injection.

import { DeadboltWasm, randomHex } from "./wasm";
import { VaultStorage } from "./storage";
import { RelayClient } from "./relay";
import { VaultManager } from "./vault_mgr";
import { SyncCoordinator } from "./sync";
import { scoreItemForOrigin } from "./match";
import {
  formatPeerId,
  type ControllerDeps, type ExtensionStatus, type FillMessage, type FillResult, type PopupRequest,
} from "./types";

export {
  HEARTBEAT_INTERVAL_MS, MAX_STATE_BLOB_HEX, PING_ALARM, PING_INTERVAL_MINUTES, RECONNECT_ALARM,
  formatPeerId, isValidRelayUrl, isValidStateBlobHex, parsePeerId,
  type ControllerDeps, type ExtensionStatus, type FillResult, type PopupRequest,
  type RelayStatus, type VaultItemOverview,
} from "./types";
export { RelayClient, decodeRelayFwd, decodeRelayPeers, encodeRelayFwd, encodeRelayReg } from "./relay";
export { VaultManager } from "./vault_mgr";
export { SyncCoordinator } from "./sync";

async function defaultFillActiveTab(
  username: string,
  password: string,
  expectedOrigin?: string,
): Promise<FillResult> {
  if (typeof chrome === "undefined" || !chrome.tabs || !chrome.scripting) {
    throw new Error("tab scripting API unavailable");
  }
  const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
  const tab = tabs[0];
  if (!tab || typeof tab.id !== "number") throw new Error("no active tab");
  if (!tab.url || !/^https?:\/\//i.test(tab.url)) {
    throw new Error("cannot autofill restricted browser page");
  }
  let curOrigin: string | null = null;
  try { curOrigin = new URL(tab.url).origin; } catch { curOrigin = null; }
  if (!curOrigin || curOrigin === "null") {
    throw new Error("cannot determine active tab origin");
  }
  if (expectedOrigin && curOrigin !== expectedOrigin) {
    throw new Error("active tab origin changed before autofill");
  }
  await chrome.scripting.executeScript({ target: { tabId: tab.id, frameIds: [0] }, files: ["dist/content.js"] });
  const msg: FillMessage = { type: "deadbolt_fill", username, password, expectedOrigin: curOrigin };
  const resp = (await chrome.tabs.sendMessage(tab.id, msg, { frameId: 0 })) as { ok?: boolean } & Partial<FillResult>;
  if (!resp || !resp.ok) throw new Error("content script rejected fill");
  return { filledUsername: Boolean(resp.filledUsername), filledPassword: Boolean(resp.filledPassword) };
}

async function defaultGetActiveTabOrigin(): Promise<string | null> {
  if (typeof chrome === "undefined" || !chrome.tabs) return null;
  const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
  const rawUrl = tabs[0]?.url;
  if (!rawUrl) return null;
  try {
    const u = new URL(rawUrl);
    return u.protocol === "http:" || u.protocol === "https:" ? u.origin : null;
  } catch {
    return null;
  }
}

export class ExtensionController {
  private readonly loadWasmFn: () => Promise<DeadboltWasm>;
  private readonly fillTabFn: (username: string, password: string, expectedOrigin?: string) => Promise<FillResult>;
  private readonly getTabOriginFn: () => Promise<string | null>;
  private readonly now: () => number;
  private wasmPromise: Promise<DeadboltWasm> | null = null;
  readonly relay: RelayClient;
  readonly vault: VaultManager;
  readonly sync: SyncCoordinator;

  constructor(deps: ControllerDeps) {
    this.loadWasmFn = deps.loadWasm;
    this.fillTabFn = deps.fillActiveTab ?? defaultFillActiveTab;
    this.getTabOriginFn = deps.getActiveTabOrigin ?? defaultGetActiveTabOrigin;
    const now = deps.now ?? (() => Date.now());
    this.now = now;
    const storage = deps.storage ?? new VaultStorage();

    this.relay = new RelayClient({
      wasm: () => this.wasm(),
      createSocket: deps.createSocket ?? ((url) => new WebSocket(url)),
      scheduleAlarm: deps.scheduleAlarm ?? (() => {}),
      clearAlarm: deps.clearAlarm ?? (() => {}),
      setInterval: deps.setInterval ?? ((fn, ms) => setInterval(fn, ms)),
      clearInterval: deps.clearInterval ?? ((id) => clearInterval(id)),
      now,
      onLog: (kind, detail) => this.vault.logLocked(kind, detail),
    });

    this.vault = new VaultManager({
      storage,
      wasm: () => this.wasm(),
      now,
      connectRelay: (url, route) => this.relay.connect(url, route),
      disconnectRelay: (manual) => this.disconnectRelay(manual),
      clearRelayError: () => this.relay.clearError(),
      onDeviceRemoved: (d) => {
        if (d.peerIdHex) this.sync.removeRouteKey(d.peerIdHex);
        if (d.roomIdHex) this.sync.removeRouteKey(d.roomIdHex);
      },
      onVaultReset: () => this.sync.clearRouteKeys(),
    });

    this.sync = new SyncCoordinator({
      relay: this.relay,
      wasm: () => this.wasm(),
      onPaired: (device) => this.vault.savePairedDevice(device),
      onLog: (kind, detail) => this.vault.withVaultLock(() => this.vault.log(kind, detail)),
      getLocalHashes: () => this.vault.getInventoryHashes(),
      exportRecords: (hashes) => this.vault.exportRecords(hashes),
      importRecords: async (records) => {
        const res = await this.vault.importRecords(records);
        if (res.added + res.updated > 0 && typeof chrome !== "undefined") {
          void chrome.runtime?.sendMessage?.({ type: "vault_changed" })?.catch?.(() => {});
        }
        return res;
      },
      now,
    });
    this.relay.setForwardHandler((ev) => this.sync.handleForward(ev));
  }

  withVaultLock<T>(fn: () => Promise<T>): Promise<T> {
    return this.vault.withVaultLock(fn);
  }

  async wasm(): Promise<DeadboltWasm> {
    const existing = this.wasmPromise;
    if (existing) {
      const current = await existing;
      if (!current.isRetired) return current;
      if (this.wasmPromise === existing) this.wasmPromise = null;
    }
    if (!this.wasmPromise) {
      const next = this.loadWasmFn().catch((err) => {
        if (this.wasmPromise === next) this.wasmPromise = null;
        throw err;
      });
      this.wasmPromise = next;
    }
    return this.wasmPromise;
  }

  connectRelay(url: string, routeIdHex: string): void { this.relay.connect(url, routeIdHex); }
  disconnectRelay(manual: boolean): void {
    this.relay.disconnect(manual);
    this.sync.clearPending("disconnected");
  }

  onAlarm(name: string): Promise<void> {
    return this.relay.onAlarm(name, async () => (await this.vault.loadState()).relayUrl);
  }

  async handle(req: PopupRequest): Promise<Record<string, unknown>> {
    try {
      switch (req.type) {
        case "status":
          return (await this.getStatus()) as unknown as Record<string, unknown>;
        case "selftest":
          return (await this.wasm()).call({ op: "selftest" }) as unknown as Record<string, unknown>;
        case "templates":
          return (await this.wasm()).call({ op: "templates_list" }) as unknown as Record<string, unknown>;
        case "init": return await this.vault.init(req);
        case "unlock": return await this.vault.unlock(req);
        case "lock": return await this.vault.lock();
        case "list": return await this.vault.list(req.query ?? "");
        case "add": return await this.vault.add(req);
        case "get": return await this.vault.get(req.id);
        case "edit": return await this.vault.edit(req);
        case "delete": return await this.vault.del(req.id);
        case "fill_active_tab": return await this.onFillActiveTab(req.id);
        case "get_active_tab_origin": return { ok: true, origin: await this.getTabOriginFn() };
        case "gen_password":
          return (await this.wasm()).call({
            op: "gen_password", rand_hex: randomHex(32),
            ...(req.len !== undefined ? { len: req.len } : {}),
            ...(req.lower !== undefined ? { lower: req.lower } : {}),
            ...(req.upper !== undefined ? { upper: req.upper } : {}),
            ...(req.digits !== undefined ? { digits: req.digits } : {}),
            ...(req.symbols !== undefined ? { symbols: req.symbols } : {}),
            ...(req.avoidAmbiguous !== undefined ? { avoid_ambiguous: req.avoidAmbiguous } : {}),
          }) as unknown as Record<string, unknown>;
        case "totp_from_uri":
          return (await this.wasm()).call({
            op: "totp_from_uri", uri: req.uri, unix_secs: req.unixSecs ?? Math.floor(this.now() / 1000),
          }) as unknown as Record<string, unknown>;
        case "recover_verify":
          return (await this.wasm()).call({
            op: "vault_recover_verify", words: req.words, key_id_hex: req.keyIdHex.trim(),
          }) as unknown as Record<string, unknown>;
        case "pair_parse": return await this.vault.pairParse(req.uri, req.label ?? "");
        case "pair_code": {
          const res = await this.sync.pairByCode(req.code, req.peerIdHex, {
            role: req.role ?? "initiator", label: req.label,
          });
          return { ok: true, device: res.device, confirmHex: res.confirmHex };
        }
        case "sync_now": return await this.onSyncNow(req);
        case "ask_device": {
          const outcome = await this.sync.requestApproval(req);
          return { ok: true, outcome };
        }
        case "device_remove": return await this.vault.removeDevice(req.id);
        case "settings_save": return await this.vault.saveSettings(req.vaultName, req.relayUrl);
        case "relay_connect": return await this.onRelayConnect();
        case "relay_disconnect":
          return await this.vault.withVaultLock(async () => {
            this.disconnectRelay(true);
            await this.vault.log("relay", "Disconnected from relay");
            return { ok: true };
          });
        case "export_blob": return { ok: true, stateBlob: await this.vault.requireBlob() };
        case "import_blob": return await this.vault.importBlob(req);
        case "reset_vault": return await this.vault.resetVault();
        default: return { ok: false, error: "unknown request" };
      }
    } catch (err) {
      return { ok: false, error: err instanceof Error ? err.message : String(err) };
    }
  }

  private async onFillActiveTab(id: string): Promise<Record<string, unknown>> {
    const item = (await this.vault.get(id)) as {
      ok?: boolean; error?: string; username?: string; password?: string; url?: string;
    };
    if (!item.ok) return { ok: false, error: item.error ?? "item not found" };
    const tabOrigin = await this.getTabOriginFn();
    if (!tabOrigin) return { ok: false, error: "cannot determine active tab origin" };
    if (scoreItemForOrigin(item.url ?? "", tabOrigin) === 0) {
      return { ok: false, error: "item URL does not match active tab origin" };
    }
    const result = await this.fillTabFn(item.username ?? "", item.password ?? "", tabOrigin);
    await this.vault.withVaultLock(() => this.vault.log("item", `item_filled (${id.slice(0, 8)})`));
    return { ok: true, ...result };
  }

  private async onRelayConnect(): Promise<Record<string, unknown>> {
    const st = await this.vault.loadState();
    if (!st.relayUrl) return { ok: false, error: "no relay URL configured" };
    const route = (await this.vault.ensureRouteId()) ?? this.relay.getActiveRouteHex();
    if (!route) return { ok: false, error: "unlock vault or pair a device first" };
    this.relay.connect(st.relayUrl, route);
    return { ok: true };
  }

  private async onSyncNow(req: Extract<PopupRequest, { type: "sync_now" }>): Promise<Record<string, unknown>> {
    const selfId = this.relay.getSelfPeerId();
    const fallbackPeer = this.relay.getPeers().find((p) => p !== selfId);
    const peerIdHex = req.peerIdHex?.trim() || (fallbackPeer ? formatPeerId(fallbackPeer) : "");
    if (!peerIdHex) return { ok: false, error: "no connected relay peer" };
    const routeKeyHex = req.routeKeyHex?.trim() || this.sync.getRouteKey(peerIdHex) || "";
    if (routeKeyHex.length !== 64) return { ok: false, error: "no derived session key for peer; pair via code first" };
    const localHashes = req.localHashes ?? (await this.vault.getInventoryHashes());
    const result = await this.sync.syncWithPeer(peerIdHex, routeKeyHex, localHashes);
    return { ok: true, ...result };
  }

  async getStatus(): Promise<ExtensionStatus> {
    const persisted = await this.vault.loadState();
    const session = this.vault.getSession();
    return {
      ok: true,
      initialized: persisted.stateBlob !== null,
      hasPendingImport: persisted.pendingImport !== null,
      unlocked: session !== null,
      vaultName: persisted.vaultName,
      vaultId: session?.vaultId ?? null,
      deviceId: session?.deviceId ?? null,
      relayUrl: persisted.relayUrl,
      relayStatus: this.relay.getStatus(),
      routeIdHex: session?.routeIdHex ?? null,
      selfPeerId: this.relay.getSelfPeerId(),
      peers: this.relay.getPeers(),
      throttledUntil: this.relay.getThrottledUntil(),
      lastError: this.relay.getLastError(),
      pairedDevices: persisted.pairedDevices,
      activity: persisted.activity,
    };
  }
}

export function isTrustedExtensionSender(
  sender: unknown,
  runtimeId: string | undefined,
  baseUrl: string,
): boolean {
  if (!runtimeId || !sender || typeof sender !== "object") return false;
  const s = sender as { id?: unknown; tab?: unknown; frameId?: unknown; url?: unknown };
  if (s.id !== runtimeId || s.tab !== undefined) return false;
  if (s.frameId !== undefined && s.frameId !== 0) return false;
  return typeof s.url === "string" && s.url.startsWith(baseUrl);
}

if (typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.onMessage) {
  const controller = new ExtensionController({
    loadWasm: () => DeadboltWasm.load(chrome.runtime.getURL("dist/deadbolt.wasm")),
    scheduleAlarm: (name, info) => chrome.alarms.create(name, info),
    clearAlarm: (name) => { void chrome.alarms.clear(name); },
  });
  const extBaseUrl = chrome.runtime.getURL("");
  chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (!isTrustedExtensionSender(sender, chrome.runtime.id, extBaseUrl)) {
      sendResponse({ ok: false, error: "unauthorized sender" });
      return false;
    }
    if (!message || typeof message !== "object" || typeof (message as { type?: unknown }).type !== "string") {
      sendResponse({ ok: false, error: "invalid message" });
      return false;
    }
    void controller.handle(message as PopupRequest).then(
      sendResponse,
      (err) => sendResponse({ ok: false, error: err instanceof Error ? err.message : String(err) }),
    );
    return true;
  });
  if (chrome.alarms && chrome.alarms.onAlarm) {
    chrome.alarms.onAlarm.addListener((alarm) => { void controller.onAlarm(alarm.name).catch(() => {}); });
  }
}