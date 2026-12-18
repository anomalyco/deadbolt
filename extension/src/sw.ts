/// Standalone Chromium MV3 service worker (zero `nativeMessaging`).
/// Loads `deadbolt.wasm`, keeps unlock credentials strictly in volatile memory,
/// manages standalone WebSocket relay framing (`0x31` RelayReg, `0x32` RelayPeers,
/// `0x30` RelayFwd, `0x54` THROTTLE, Close `4029`), and answers popup messages.

import {
  DeadboltWasm,
  bytesToHex,
  hexToBytes,
  randomHex,
  type WasmResponse,
} from "./wasm";
import { VaultStorage, type ActivityEntry, type PairedDevice } from "./storage";

export const PING_ALARM = "deadbolt-relay-ping";
export const RECONNECT_ALARM = "deadbolt-relay-reconnect";
export const HEARTBEAT_INTERVAL_MS = 20_000;
export const PING_INTERVAL_MINUTES = 0.5;
export const MAX_STATE_BLOB_HEX = 3_500_000;
const MIN_STATE_BLOB_HEX = 256;
const TAG_RELAY_FWD = 0x30;
const TAG_RELAY_REG = 0x31;
const TAG_RELAY_PEERS = 0x32;
const TAG_THROTTLE = 0x54;
const WS_CLOSE_THROTTLE = 4029;
const MIN_BACKOFF_MS = 5_000;
const MAX_BACKOFF_MS = 300_000;
const RELAY_REG_LEN = 41;

export type RelayStatus = "disconnected" | "connecting" | "connected" | "throttled";

export interface VaultItemOverview {
  id: string;
  title: string;
  username: string;
  url: string;
  tags: string[];
  template: string;
}

export interface ExtensionStatus {
  ok: true;
  initialized: boolean;
  hasPendingImport: boolean;
  unlocked: boolean;
  vaultName: string;
  vaultId: string | null;
  deviceId: string | null;
  relayUrl: string;
  relayStatus: RelayStatus;
  routeIdHex: string | null;
  selfPeerId: number;
  peers: number[];
  throttledUntil: number;
  lastError: string | null;
  pairedDevices: PairedDevice[];
  activity: ActivityEntry[];
}

export type PopupRequest =
  | { type: "status" }
  | { type: "selftest" }
  | { type: "templates" }
  | { type: "init"; password: string; vaultName?: string; relayUrl?: string; fastKdf?: boolean }
  | { type: "unlock"; password: string; secretKey: string }
  | { type: "lock" }
  | { type: "list"; query?: string }
  | {
      type: "add";
      title: string;
      username: string;
      passwordVal: string;
      url: string;
      notes: string;
      template?: string;
      tags?: string[];
    }
  | { type: "get"; id: string }
  | {
      type: "edit";
      id: string;
      title?: string;
      username?: string;
      passwordVal?: string;
      url?: string;
      notes?: string;
      template?: string;
      tags?: string[];
    }
  | { type: "delete"; id: string }
  | { type: "recover_verify"; words: string; keyIdHex: string }
  | { type: "pair_parse"; uri: string; label?: string }
  | { type: "device_remove"; id: string }
  | { type: "settings_save"; vaultName: string; relayUrl: string }
  | { type: "relay_connect" }
  | { type: "relay_disconnect" }
  | { type: "export_blob" }
  | { type: "import_blob"; stateBlob: string; vaultName?: string; password?: string; secretKey?: string }
  | { type: "reset_vault" };

interface VolatileSession {
  password: string;
  secretKey: string;
  vaultId: string;
  deviceId: string;
  routeIdHex: string | null;
}

export function isValidRelayUrl(raw: string): boolean {
  if (raw === "") return true;
  try {
    const u = new URL(raw);
    return u.protocol === "ws:" || u.protocol === "wss:";
  } catch {
    return false;
  }
}

export function encodeRelayReg(routeIdHex: string, peerId: number): Uint8Array {
  const out = new Uint8Array(RELAY_REG_LEN);
  out[0] = TAG_RELAY_REG;
  const route = hexToBytes(routeIdHex);
  if (route.length !== 32) throw new Error("routeId must be 32 bytes");
  out.set(route, 1);
  new DataView(out.buffer).setUint32(33, peerId >>> 0, true);
  return out;
}

export function decodeRelayPeers(bytes: Uint8Array): { selfId: number; peers: number[] } | null {
  if (bytes.length < 6 || bytes[0] !== TAG_RELAY_PEERS) return null;
  const count = bytes[5]!;
  if (bytes.length !== 6 + count * 4) return null;
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const selfId = dv.getUint32(1, true);
  const peers: number[] = [];
  for (let i = 0; i < count; i += 1) {
    peers.push(dv.getUint32(6 + i * 4, true));
  }
  return { selfId, peers };
}

type IntervalHandle = ReturnType<typeof setInterval>;

export interface ControllerDeps {
  loadWasm: () => Promise<DeadboltWasm>;
  storage?: VaultStorage;
  createSocket?: (url: string) => WebSocket;
  scheduleAlarm?: (name: string, info: { delayInMinutes?: number; periodInMinutes?: number }) => void;
  clearAlarm?: (name: string) => void;
  setInterval?: (fn: () => void, ms: number) => IntervalHandle;
  clearInterval?: (id: IntervalHandle) => void;
  now?: () => number;
}

export function isValidStateBlobHex(blob: string): boolean {
  return (
    blob.length >= MIN_STATE_BLOB_HEX &&
    blob.length <= MAX_STATE_BLOB_HEX &&
    (blob.length & 1) === 0 &&
    /^[0-9a-fA-F]+$/.test(blob)
  );
}

export class ExtensionController {
  private readonly loadWasmFn: () => Promise<DeadboltWasm>;
  private readonly storage: VaultStorage;
  private readonly createSocket: (url: string) => WebSocket;
  private readonly scheduleAlarm: (
    name: string,
    info: { delayInMinutes?: number; periodInMinutes?: number },
  ) => void;
  private readonly clearAlarm: (name: string) => void;
  private readonly setIntervalFn: (fn: () => void, ms: number) => IntervalHandle;
  private readonly clearIntervalFn: (id: IntervalHandle) => void;
  private readonly now: () => number;

  private wasmPromise: Promise<DeadboltWasm> | null = null;
  private vaultLock: Promise<void> = Promise.resolve();
  private session: VolatileSession | null = null;
  private ws: WebSocket | null = null;
  private heartbeatTimer: IntervalHandle | null = null;
  private relayStatus: RelayStatus = "disconnected";
  private activeRouteHex: string | null = null;
  private selfPeerId = 0;
  private peers: number[] = [];
  private throttledUntil = 0;
  private backoffMs = MIN_BACKOFF_MS;
  private lastError: string | null = null;
  private manualDisconnect = false;

  constructor(deps: ControllerDeps) {
    this.loadWasmFn = deps.loadWasm;
    this.storage = deps.storage ?? new VaultStorage();
    this.createSocket = deps.createSocket ?? ((url) => new WebSocket(url));
    this.scheduleAlarm = deps.scheduleAlarm ?? (() => {});
    this.clearAlarm = deps.clearAlarm ?? (() => {});
    this.setIntervalFn = deps.setInterval ?? ((fn, ms) => setInterval(fn, ms));
    this.clearIntervalFn = deps.clearInterval ?? ((id) => clearInterval(id));
    this.now = deps.now ?? (() => Date.now());
  }

  async withVaultLock<T>(fn: () => Promise<T>): Promise<T> {
    const prev = this.vaultLock;
    let release!: () => void;
    this.vaultLock = new Promise<void>((resolve) => {
      release = resolve;
    });
    await prev;
    try {
      return await fn();
    } finally {
      release();
    }
  }

  private async writeStateBlob(stateBlob: string): Promise<void> {
    if (stateBlob.length > MAX_STATE_BLOB_HEX) {
      throw new Error("encrypted snapshot exceeds maximum size");
    }
    await this.storage.setBlob(stateBlob);
  }

  async wasm(): Promise<DeadboltWasm> {
    if (!this.wasmPromise) {
      this.wasmPromise = this.loadWasmFn().catch((err) => {
        this.wasmPromise = null;
        throw err;
      });
    }
    return this.wasmPromise;
  }

  private async log(kind: ActivityEntry["kind"], detail: string): Promise<void> {
    await this.storage.appendActivity({ ts: this.now(), kind, detail });
  }

  private requireSession(): VolatileSession {
    if (!this.session) throw new Error("vault is locked");
    return this.session;
  }

  private async requireBlob(): Promise<string> {
    const persisted = await this.storage.load();
    if (!persisted.stateBlob) throw new Error("vault not initialized");
    return persisted.stateBlob;
  }

  private async ensureRouteId(stateBlob?: string): Promise<string | null> {
    if (!this.session) return null;
    if (this.session.routeIdHex) return this.session.routeIdHex;
    const blob = stateBlob ?? (await this.requireBlob());
    const core = await this.wasm();
    const res = core.call<WasmResponse & { route_id_hex: string }>({
      op: "vault_route",
      password: this.session.password,
      secret_key: this.session.secretKey,
      state_blob: blob,
    });
    if (res.ok) {
      this.session.routeIdHex = res.route_id_hex;
      return res.route_id_hex;
    }
    return null;
  }

  async handle(req: PopupRequest): Promise<Record<string, unknown>> {
    try {
      switch (req.type) {
        case "status":
          return (await this.getStatus()) as unknown as Record<string, unknown>;
        case "selftest": {
          const core = await this.wasm();
          return core.call({ op: "selftest" }) as unknown as Record<string, unknown>;
        }
        case "templates": {
          const core = await this.wasm();
          return core.call({ op: "templates_list" }) as unknown as Record<string, unknown>;
        }
        case "init":
          return await this.withVaultLock(() => this.onInit(req));
        case "unlock":
          return await this.withVaultLock(() => this.onUnlock(req));
        case "lock":
          return await this.withVaultLock(async () => {
            this.lockSession();
            await this.log("vault", "Vault locked");
            return { ok: true };
          });
        case "list":
          return await this.onList(req.query ?? "");
        case "add":
          return await this.withVaultLock(() => this.onAdd(req));
        case "get":
          return await this.onGet(req.id);
        case "edit":
          return await this.withVaultLock(() => this.onEdit(req));
        case "delete":
          return await this.withVaultLock(() => this.onDelete(req.id));
        case "recover_verify": {
          const core = await this.wasm();
          return core.call({
            op: "vault_recover_verify",
            words: req.words,
            key_id_hex: req.keyIdHex.trim(),
          }) as unknown as Record<string, unknown>;
        }
        case "pair_parse":
          return await this.withVaultLock(() => this.onPairParse(req.uri, req.label ?? ""));
        case "device_remove":
          return await this.withVaultLock(async () => {
            const st = await this.storage.load();
            const next = st.pairedDevices.filter((d) => d.id !== req.id);
            await this.storage.setDevices(next);
            await this.log("pair", "Removed paired device record");
            return { ok: true, pairedDevices: next };
          });
        case "settings_save":
          return await this.withVaultLock(async () => {
            const relayUrl = req.relayUrl.trim();
            const vaultName = req.vaultName.trim() || "Personal";
            if (!isValidRelayUrl(relayUrl)) {
              return { ok: false, error: "relay URL must use ws:// or wss://" };
            }
            await this.storage.setMeta(vaultName, relayUrl);
            await this.log("vault", relayUrl ? "relay_updated" : "relay_cleared");
            this.disconnectRelay(true);
            if (relayUrl && this.session) {
              const route = await this.ensureRouteId();
              if (route) this.connectRelay(relayUrl, route);
            }
            return { ok: true };
          });
        case "relay_connect": {
          const st = await this.storage.load();
          if (!st.relayUrl) return { ok: false, error: "no relay URL configured" };
          const route = (await this.ensureRouteId()) ?? this.activeRouteHex;
          if (!route) return { ok: false, error: "unlock vault or pair a device first" };
          this.connectRelay(st.relayUrl, route);
          return { ok: true };
        }
        case "relay_disconnect":
          return await this.withVaultLock(async () => {
            this.disconnectRelay(true);
            await this.log("relay", "Disconnected from relay");
            return { ok: true };
          });
        case "export_blob": {
          const blob = await this.requireBlob();
          return { ok: true, stateBlob: blob };
        }
        case "import_blob":
          return await this.withVaultLock(() => this.onImportBlob(req));
        case "reset_vault":
          return await this.withVaultLock(async () => {
            this.lockSession();
            await this.storage.clearAll();
            return { ok: true };
          });
        default:
          return { ok: false, error: "unknown request" };
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return { ok: false, error: msg };
    }
  }

  private async onInit(req: Extract<PopupRequest, { type: "init" }>): Promise<Record<string, unknown>> {
    const relayUrl = (req.relayUrl ?? "").trim();
    const vaultName = (req.vaultName ?? "").trim() || "Personal";
    if (!isValidRelayUrl(relayUrl)) {
      return { ok: false, error: "relay URL must use ws:// or wss://" };
    }
    const core = await this.wasm();
    const randHex = randomHex(288);
    const res = core.call<
      WasmResponse & {
        vault_id: string;
        device_id: string;
        secret_key: string;
        recovery_key_id: string;
        recovery_words: string;
        state_blob: string;
      }
    >({
      op: "vault_init",
      password: req.password,
      rand_hex: randHex,
      fast_kdf: req.fastKdf ?? false,
    });
    if (!res.ok) return { ok: false, error: res.error ?? "vault init failed" };

    await this.writeStateBlob(res.state_blob);
    await this.storage.setPendingImport(null);
    await this.storage.setMeta(vaultName, relayUrl);
    await this.log("vault", "vault_initialized");

    this.session = {
      password: req.password,
      secretKey: res.secret_key,
      vaultId: res.vault_id,
      deviceId: res.device_id,
      routeIdHex: null,
    };
    this.lastError = null;
    if (relayUrl) {
      const routeIdHex = await this.ensureRouteId(res.state_blob);
      if (routeIdHex) this.connectRelay(relayUrl, routeIdHex);
    }

    return {
      ok: true,
      vault_id: res.vault_id,
      device_id: res.device_id,
      secret_key: res.secret_key,
      recovery_key_id: res.recovery_key_id,
      recovery_words: res.recovery_words,
    };
  }

  private async commitVerifiedImport(
    stateBlob: string,
    password: string,
    secretKey: string,
    res: { vault_id: string; device_id: string; items: VaultItemOverview[] },
    vaultName?: string,
  ): Promise<Record<string, unknown>> {
    await this.writeStateBlob(stateBlob);
    const st = await this.storage.load();
    if (vaultName?.trim()) {
      await this.storage.setMeta(vaultName.trim(), st.relayUrl);
    }
    await this.storage.setPendingImport(null);
    this.disconnectRelay(true);
    this.session = {
      password,
      secretKey,
      vaultId: res.vault_id,
      deviceId: res.device_id,
      routeIdHex: null,
    };
    this.lastError = null;
    await this.log("vault", "vault_imported");
    if (st.relayUrl) {
      const routeIdHex = await this.ensureRouteId(stateBlob);
      if (routeIdHex) this.connectRelay(st.relayUrl, routeIdHex);
    }
    return {
      ok: true,
      pending: false,
      imported: true,
      vault_id: res.vault_id,
      device_id: res.device_id,
      items: res.items,
    };
  }

  private async onImportBlob(
    req: Extract<PopupRequest, { type: "import_blob" }>,
  ): Promise<Record<string, unknown>> {
    const blob = req.stateBlob.trim();
    if (blob.length > MAX_STATE_BLOB_HEX) {
      return { ok: false, error: "encrypted snapshot exceeds maximum size" };
    }
    if (!isValidStateBlobHex(blob)) {
      return { ok: false, error: "invalid encrypted snapshot hex" };
    }
    const normalized = blob.toLowerCase();
    const hasExplicitCreds = req.password !== undefined || req.secretKey !== undefined;
    let password: string;
    let secretKey: string;
    if (hasExplicitCreds) {
      password = req.password ?? "";
      secretKey = (req.secretKey ?? "").trim();
      if (!password || !secretKey) {
        return { ok: false, error: "password and secret key are required to import" };
      }
    } else if (this.session) {
      password = this.session.password;
      secretKey = this.session.secretKey;
    } else {
      const trimmedName = req.vaultName?.trim();
      await this.storage.setPendingImport(
        trimmedName ? { stateBlob: normalized, vaultName: trimmedName } : { stateBlob: normalized },
      );
      await this.log("vault", "pending_import_staged");
      return { ok: true, pending: true };
    }

    const core = await this.wasm();
    const res = core.call<
      WasmResponse & { vault_id: string; device_id: string; items: VaultItemOverview[] }
    >({
      op: "vault_unlock_list",
      password,
      secret_key: secretKey,
      state_blob: normalized,
    });
    if (!res.ok) return { ok: false, error: res.error ?? "import authentication failed" };
    return await this.commitVerifiedImport(normalized, password, secretKey, res, req.vaultName);
  }

  private async onUnlock(req: Extract<PopupRequest, { type: "unlock" }>): Promise<Record<string, unknown>> {
    const persisted = await this.storage.load();
    const secretKey = req.secretKey.trim();
    const core = await this.wasm();

    if (persisted.pendingImport) {
      const pending = persisted.pendingImport;
      if (!isValidStateBlobHex(pending.stateBlob)) {
        await this.storage.setPendingImport(null);
        if (!persisted.stateBlob) {
          return { ok: false, error: "invalid staged encrypted snapshot" };
        }
      } else {
        const pendingRes = core.call<
          WasmResponse & { vault_id: string; device_id: string; items: VaultItemOverview[] }
        >({
          op: "vault_unlock_list",
          password: req.password,
          secret_key: secretKey,
          state_blob: pending.stateBlob,
        });
        if (pendingRes.ok) {
          return await this.commitVerifiedImport(
            pending.stateBlob,
            req.password,
            secretKey,
            pendingRes,
            pending.vaultName,
          );
        }
        if (!persisted.stateBlob) {
          return { ok: false, error: pendingRes.error ?? "unlock failed" };
        }
      }
    }

    if (!persisted.stateBlob) return { ok: false, error: "vault not initialized" };
    const res = core.call<
      WasmResponse & { vault_id: string; device_id: string; items: VaultItemOverview[] }
    >({
      op: "vault_unlock_list",
      password: req.password,
      secret_key: secretKey,
      state_blob: persisted.stateBlob,
    });
    if (!res.ok) return { ok: false, error: res.error ?? "unlock failed" };

    if (persisted.pendingImport) {
      await this.storage.setPendingImport(null);
    }
    this.session = {
      password: req.password,
      secretKey,
      vaultId: res.vault_id,
      deviceId: res.device_id,
      routeIdHex: null,
    };
    this.lastError = null;
    await this.log("vault", "Vault unlocked");
    if (persisted.relayUrl) {
      const routeIdHex = await this.ensureRouteId(persisted.stateBlob);
      if (routeIdHex) this.connectRelay(persisted.relayUrl, routeIdHex);
    }
    return { ok: true, vault_id: res.vault_id, device_id: res.device_id, items: res.items };
  }

  private async onList(query: string): Promise<Record<string, unknown>> {
    const s = this.requireSession();
    const blob = await this.requireBlob();
    const core = await this.wasm();
    const res = core.call<
      WasmResponse & { vault_id: string; device_id: string; items: VaultItemOverview[] }
    >({
      op: "vault_unlock_list",
      password: s.password,
      secret_key: s.secretKey,
      state_blob: blob,
    });
    if (!res.ok) return { ok: false, error: res.error ?? "list failed" };
    const trimmed = query.trim();
    if (!trimmed) return res as unknown as Record<string, unknown>;
    const filtered = res.items.filter((item) => {
      const m = core.call<WasmResponse & { matched: boolean }>({
        op: "approval_match",
        query: trimmed,
        title: item.title,
        username: item.username,
        url: item.url,
        tags: item.tags,
      });
      return m.ok && m.matched;
    });
    return { ok: true, vault_id: res.vault_id, device_id: res.device_id, items: filtered };
  }

  private async onAdd(req: Extract<PopupRequest, { type: "add" }>): Promise<Record<string, unknown>> {
    const s = this.requireSession();
    const blob = await this.requireBlob();
    const core = await this.wasm();
    const res = core.call<WasmResponse & { id: string; state_blob: string }>({
      op: "vault_add",
      password: s.password,
      secret_key: s.secretKey,
      state_blob: blob,
      item_id_hex: randomHex(16),
      nonce_hex: randomHex(24),
      title: req.title,
      username: req.username,
      password_val: req.passwordVal,
      url: req.url,
      notes: req.notes,
      template: req.template ?? "login",
      tags: req.tags ?? [],
    });
    if (!res.ok) return { ok: false, error: res.error ?? "add failed" };
    await this.writeStateBlob(res.state_blob);
    await this.log("item", `item_added (${res.id.slice(0, 8)})`);
    return { ok: true, id: res.id };
  }

  private async onGet(id: string): Promise<Record<string, unknown>> {
    const s = this.requireSession();
    const blob = await this.requireBlob();
    const core = await this.wasm();
    return core.call({
      op: "vault_get",
      password: s.password,
      secret_key: s.secretKey,
      state_blob: blob,
      id,
    }) as unknown as Record<string, unknown>;
  }

  private async onEdit(req: Extract<PopupRequest, { type: "edit" }>): Promise<Record<string, unknown>> {
    const s = this.requireSession();
    const blob = await this.requireBlob();
    const core = await this.wasm();
    const payload: Record<string, unknown> = {
      op: "vault_edit",
      password: s.password,
      secret_key: s.secretKey,
      state_blob: blob,
      nonce_hex: randomHex(24),
      id: req.id,
    };
    if (req.title !== undefined) payload.title = req.title;
    if (req.username !== undefined) payload.username = req.username;
    if (req.passwordVal !== undefined) payload.password_val = req.passwordVal;
    if (req.url !== undefined) payload.url = req.url;
    if (req.notes !== undefined) payload.notes = req.notes;
    if (req.template !== undefined) payload.template = req.template;
    if (req.tags !== undefined) payload.tags = req.tags;

    const res = core.call<WasmResponse & { id: string; state_blob: string }>(payload);
    if (!res.ok) return { ok: false, error: res.error ?? "edit failed" };
    await this.writeStateBlob(res.state_blob);
    await this.log("item", `item_edited (${res.id.slice(0, 8)})`);
    return { ok: true, id: res.id };
  }

  private async onDelete(id: string): Promise<Record<string, unknown>> {
    const s = this.requireSession();
    const blob = await this.requireBlob();
    const core = await this.wasm();
    const res = core.call<WasmResponse & { id: string; state_blob: string }>({
      op: "vault_delete",
      password: s.password,
      secret_key: s.secretKey,
      state_blob: blob,
      nonce_hex: randomHex(24),
      id,
    });
    if (!res.ok) return { ok: false, error: res.error ?? "delete failed" };
    await this.writeStateBlob(res.state_blob);
    await this.log("item", `item_deleted (${id.slice(0, 8)})`);
    return { ok: true, id: res.id };
  }

  private async onPairParse(uri: string, label: string): Promise<Record<string, unknown>> {
    const core = await this.wasm();
    const parsed = core.call<
      WasmResponse & {
        version: number;
        room_id_hex: string;
        psk_hex: string;
        relay_hint: string;
        host_pk_hash_hex: string;
      }
    >({ op: "qr_parse", uri: uri.trim() });
    if (!parsed.ok) return { ok: false, error: parsed.error ?? "invalid pairing URI" };

    // Persist only public metadata; `psk_hex` is never written to storage.
    const st = await this.storage.load();
    const device: PairedDevice = {
      id: randomHex(8),
      label: label.trim() || `Peer ${parsed.host_pk_hash_hex.slice(0, 8)}`,
      roomIdHex: parsed.room_id_hex,
      relayHint: parsed.relay_hint,
      hostPkHashHex: parsed.host_pk_hash_hex,
      pairedAt: this.now(),
    };
    const next = [device, ...st.pairedDevices.filter((d) => d.roomIdHex !== device.roomIdHex)];
    await this.storage.setDevices(next);
    await this.log("pair", `Paired room ${parsed.room_id_hex.slice(0, 8)}`);

    const targetRelay =
      parsed.relay_hint && isValidRelayUrl(parsed.relay_hint) ? parsed.relay_hint : st.relayUrl;
    if (targetRelay && this.session) {
      const route = await this.ensureRouteId(st.stateBlob ?? undefined);
      if (route) this.connectRelay(targetRelay, route);
    }

    return {
      ok: true,
      device,
      version: parsed.version,
      room_id_hex: parsed.room_id_hex,
      relay_hint: parsed.relay_hint,
      host_pk_hash_hex: parsed.host_pk_hash_hex,
    };
  }

  private lockSession(): void {
    this.session = null;
    this.disconnectRelay(true);
  }

  connectRelay(url: string, routeIdHex: string): void {
    if (!isValidRelayUrl(url) || !url) return;
    if (routeIdHex.length !== 64) return;
    this.manualDisconnect = false;
    this.activeRouteHex = routeIdHex;

    const remaining = this.throttledUntil - this.now();
    if (remaining > 0) {
      this.relayStatus = "throttled";
      this.scheduleAlarm(RECONNECT_ALARM, { delayInMinutes: Math.max(remaining / 60_000, 0.05) });
      return;
    }

    this.stopHeartbeat();
    if (this.ws) {
      try {
        this.ws.close(1000, "reconnecting");
      } catch {
        // ignore close errors on stale sockets
      }
      this.ws = null;
    }

    this.relayStatus = "connecting";
    let sock: WebSocket;
    try {
      sock = this.createSocket(url);
    } catch (err) {
      this.relayStatus = "disconnected";
      this.lastError = err instanceof Error ? err.message : String(err);
      return;
    }
    sock.binaryType = "arraybuffer";
    this.ws = sock;

    sock.addEventListener("open", () => {
      if (this.ws !== sock) return;
      this.relayStatus = "connected";
      this.backoffMs = MIN_BACKOFF_MS;
      this.throttledUntil = 0;
      this.lastError = null;
      this.sendRegister();
      this.startHeartbeat();
      this.scheduleAlarm(PING_ALARM, { periodInMinutes: PING_INTERVAL_MINUTES });
      void this.withVaultLock(() => this.log("relay", "Connected to relay"));
    });

    sock.addEventListener("message", (ev) => {
      if (this.ws !== sock) return;
      void this.onRelayMessage(ev.data);
    });

    sock.addEventListener("close", (ev) => {
      if (this.ws !== sock) return;
      this.ws = null;
      this.stopHeartbeat();
      this.clearAlarm(PING_ALARM);
      this.peers = [];
      if (this.manualDisconnect) {
        this.relayStatus = "disconnected";
        return;
      }
      if (ev.code === WS_CLOSE_THROTTLE) {
        const waitMs = Math.max(this.throttledUntil - this.now(), this.backoffMs);
        this.throttledUntil = this.now() + waitMs;
        this.backoffMs = Math.min(this.backoffMs * 2, MAX_BACKOFF_MS);
        this.relayStatus = "throttled";
        this.lastError = ev.reason || "relay throttled (4029)";
        this.scheduleAlarm(RECONNECT_ALARM, { delayInMinutes: Math.max(waitMs / 60_000, 0.05) });
        void this.withVaultLock(() => this.log("throttle", `Close 4029: retry in ${waitMs}ms`));
        return;
      }
      this.relayStatus = "disconnected";
      this.lastError = ev.reason || `closed (${ev.code})`;
      this.scheduleAlarm(RECONNECT_ALARM, {
        delayInMinutes: Math.max(this.backoffMs / 60_000, 0.05),
      });
      this.backoffMs = Math.min(this.backoffMs * 2, MAX_BACKOFF_MS);
    });

    sock.addEventListener("error", () => {
      if (this.ws !== sock) return;
      this.stopHeartbeat();
      this.lastError = "relay socket error";
    });
  }

  private startHeartbeat(): void {
    this.stopHeartbeat();
    this.heartbeatTimer = this.setIntervalFn(() => {
      if (this.ws && this.ws.readyState === 1) {
        this.sendRegister();
      } else {
        this.stopHeartbeat();
      }
    }, HEARTBEAT_INTERVAL_MS);
  }

  private stopHeartbeat(): void {
    if (this.heartbeatTimer !== null) {
      this.clearIntervalFn(this.heartbeatTimer);
      this.heartbeatTimer = null;
    }
  }

  disconnectRelay(manual: boolean): void {
    this.manualDisconnect = manual;
    this.stopHeartbeat();
    this.clearAlarm(PING_ALARM);
    this.clearAlarm(RECONNECT_ALARM);
    if (this.ws) {
      const sock = this.ws;
      this.ws = null;
      try {
        sock.close(1000, "closed");
      } catch {
        // ignore close errors
      }
    }
    this.relayStatus = "disconnected";
    this.peers = [];
    this.selfPeerId = 0;
  }

  private sendRegister(): void {
    if (!this.ws || this.ws.readyState !== 1 || !this.activeRouteHex) return;
    this.ws.send(encodeRelayReg(this.activeRouteHex, this.selfPeerId));
  }

  private async onRelayMessage(data: unknown): Promise<void> {
    if (!(data instanceof ArrayBuffer)) return;
    const bytes = new Uint8Array(data);
    if (bytes.length === 0) return;
    const tag = bytes[0];
    if (tag === TAG_THROTTLE) {
      try {
        const core = await this.wasm();
        const dec = core.call<WasmResponse & { retry_after_ms: number; reason: string }>({
          op: "ws_throttle_decode",
          payload_hex: bytesToHex(bytes),
        });
        if (dec.ok) {
          const waitMs = Math.min(Math.max(dec.retry_after_ms, 0), MAX_BACKOFF_MS);
          this.throttledUntil = this.now() + waitMs;
          this.relayStatus = "throttled";
          this.lastError = `throttled: ${dec.reason}`;
          await this.withVaultLock(() => this.log("throttle", `THROTTLE ${waitMs}ms (${dec.reason})`));
        }
      } catch {
        await this.withVaultLock(() => this.log("throttle", "Received undecodable THROTTLE frame"));
      }
      return;
    }
    if (tag === TAG_RELAY_PEERS) {
      const parsed = decodeRelayPeers(bytes);
      if (parsed) {
        this.selfPeerId = parsed.selfId;
        this.peers = parsed.peers;
      }
      return;
    }
    if (tag === TAG_RELAY_FWD) {
      await this.withVaultLock(() => this.log("relay", `Received relay frame (${bytes.length} B)`));
    }
  }

  async onAlarm(name: string): Promise<void> {
    if (name === PING_ALARM) {
      // Packaged MV3 alarm (30 s minimum) is used solely for wake/reconnect recovery.
      if ((!this.ws || this.ws.readyState !== 1) && !this.manualDisconnect && this.activeRouteHex) {
        const st = await this.storage.load();
        if (st.relayUrl) this.connectRelay(st.relayUrl, this.activeRouteHex);
      }
      return;
    }
    if (name === RECONNECT_ALARM && !this.manualDisconnect && this.activeRouteHex) {
      const st = await this.storage.load();
      if (st.relayUrl) this.connectRelay(st.relayUrl, this.activeRouteHex);
    }
  }

  async getStatus(): Promise<ExtensionStatus> {
    const persisted = await this.storage.load();
    return {
      ok: true,
      initialized: persisted.stateBlob !== null,
      hasPendingImport: persisted.pendingImport !== null,
      unlocked: this.session !== null,
      vaultName: persisted.vaultName,
      vaultId: this.session?.vaultId ?? null,
      deviceId: this.session?.deviceId ?? null,
      relayUrl: persisted.relayUrl,
      relayStatus: this.relayStatus,
      routeIdHex: this.session?.routeIdHex ?? null,
      selfPeerId: this.selfPeerId,
      peers: [...this.peers],
      throttledUntil: this.throttledUntil,
      lastError: this.lastError,
      pairedDevices: persisted.pairedDevices,
      activity: persisted.activity,
    };
  }
}

if (typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.onMessage) {
  const controller = new ExtensionController({
    loadWasm: () => DeadboltWasm.load(chrome.runtime.getURL("dist/deadbolt.wasm")),
    scheduleAlarm: (name, info) => chrome.alarms.create(name, info),
    clearAlarm: (name) => {
      void chrome.alarms.clear(name);
    },
  });

  chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
    if (!message || typeof message !== "object" || typeof (message as { type?: unknown }).type !== "string") {
      sendResponse({ ok: false, error: "invalid message" });
      return false;
    }
    void controller.handle(message as PopupRequest).then(sendResponse);
    return true;
  });

  if (chrome.alarms && chrome.alarms.onAlarm) {
    chrome.alarms.onAlarm.addListener((alarm) => {
      void controller.onAlarm(alarm.name);
    });
  }
}
