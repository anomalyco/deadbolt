/// Serialized vault lifecycle and CRUD manager over `DeadboltWasm` + `VaultStorage`.
/// Enforces `withVaultLock`, `MAX_STATE_BLOB_HEX`, staged verified `pending_import`,
/// volatile-only credentials, and opaque activity logs (zero plaintext titles/secrets).

import type { ActivityEntry, PairedDevice, PersistedState, VaultStorage } from "./storage";
import { randomHex, type WasmResponse } from "./wasm";
import {
  MAX_STATE_BLOB_HEX, isValidRelayUrl, isValidStateBlobHex,
  type ImportRecordsResult, type PopupRequest, type SyncRecord, type VaultItemOverview,
  type VolatileSession, type WasmCore,
} from "./types";

export interface VaultManagerDeps {
  storage: VaultStorage;
  wasm: () => Promise<WasmCore>;
  now: () => number;
  connectRelay: (url: string, routeIdHex: string) => void;
  disconnectRelay: (manual: boolean) => void;
  clearRelayError: () => void;
  onDeviceRemoved?: (device: PairedDevice) => void;
  onVaultReset?: () => void;
}

type UnlockListResp = WasmResponse & {
  vault_id: string; device_id: string; items: VaultItemOverview[];
  unlock_key_hex?: string; max_updated_at?: number;
};
type MutateResp = WasmResponse & { id: string; state_blob: string; max_updated_at?: number };

export class VaultManager {
  private readonly deps: VaultManagerDeps;
  private vaultLock: Promise<void> = Promise.resolve();
  private session: VolatileSession | null = null;

  constructor(deps: VaultManagerDeps) { this.deps = deps; }
  getSession(): VolatileSession | null { return this.session; }
  loadState(): Promise<PersistedState> { return this.deps.storage.load(); }

  async withVaultLock<T>(fn: () => Promise<T>): Promise<T> {
    const prev = this.vaultLock;
    let release!: () => void;
    this.vaultLock = new Promise<void>((resolve) => { release = resolve; });
    await prev;
    try { return await fn(); } finally { release(); }
  }

  async log(kind: ActivityEntry["kind"], detail: string): Promise<void> {
    await this.deps.storage.appendActivity({ ts: this.deps.now(), kind, detail });
  }

  logLocked(kind: ActivityEntry["kind"], detail: string): void {
    void this.withVaultLock(() => this.log(kind, detail)).catch(() => {});
  }

  private async writeStateBlob(stateBlob: string): Promise<void> {
    if (stateBlob.length > MAX_STATE_BLOB_HEX) throw new Error("encrypted snapshot exceeds maximum size");
    await this.deps.storage.setBlob(stateBlob);
  }

  private requireSession(): VolatileSession {
    if (!this.session) throw new Error("vault is locked");
    return this.session;
  }

  async requireBlob(): Promise<string> {
    const persisted = await this.deps.storage.load();
    if (!persisted.stateBlob) throw new Error("vault not initialized");
    return persisted.stateBlob;
  }

  private callUnlockList(core: WasmCore, password: string, secretKey: string, stateBlob: string): UnlockListResp {
    return core.call<UnlockListResp>({
      op: "vault_unlock_list",
      password,
      secret_key: secretKey,
      state_blob: stateBlob,
    });
  }

  private callUnlockListWithKey(core: WasmCore, unlockKeyHex: string, stateBlob: string): UnlockListResp {
    return core.call<UnlockListResp>({
      op: "vault_unlock_list",
      unlock_key_hex: unlockKeyHex,
      state_blob: stateBlob,
    });
  }

  async ensureRouteId(stateBlob?: string): Promise<string | null> {
    if (!this.session) return null;
    if (this.session.routeIdHex) return this.session.routeIdHex;
    const blob = stateBlob ?? (await this.requireBlob());
    const core = await this.deps.wasm();
    const res = core.call<WasmResponse & { route_id_hex: string }>({
      op: "vault_route",
      unlock_key_hex: this.session.unlockKeyHex,
      state_blob: blob,
    });
    if (!res.ok) return null;
    this.session.routeIdHex = res.route_id_hex;
    return res.route_id_hex;
  }

  private async connectIfConfigured(relayUrl: string, stateBlob?: string): Promise<void> {
    if (!relayUrl || !this.session) return;
    const route = await this.ensureRouteId(stateBlob);
    if (route) this.deps.connectRelay(relayUrl, route);
  }

  private lockSession(): void {
    this.session = null;
    this.deps.disconnectRelay(true);
  }

  lock(): Promise<Record<string, unknown>> {
    return this.withVaultLock(async () => {
      this.lockSession();
      await this.log("vault", "Vault locked");
      return { ok: true };
    });
  }

  init(req: Extract<PopupRequest, { type: "init" }>): Promise<Record<string, unknown>> {
    return this.withVaultLock(async () => {
      const relayUrl = (req.relayUrl ?? "").trim();
      const vaultName = (req.vaultName ?? "").trim() || "Personal";
      if (!isValidRelayUrl(relayUrl)) return { ok: false, error: "relay URL must use ws:// or wss://" };
      const core = await this.deps.wasm();
      const res = core.call<WasmResponse & {
        vault_id: string; device_id: string; secret_key: string;
        recovery_key_id: string; recovery_words: string; state_blob: string; unlock_key_hex?: string;
      }>({ op: "vault_init", password: req.password, rand_hex: randomHex(288), fast_kdf: req.fastKdf ?? false });
      if (!res.ok) return { ok: false, error: res.error ?? "vault init failed" };

      await this.writeStateBlob(res.state_blob);
      await this.deps.storage.setPendingImport(null);
      await this.deps.storage.setMeta(vaultName, relayUrl);
      await this.deps.storage.setWatermark(res.vault_id, 0);
      await this.log("vault", "vault_initialized");
      if (!res.unlock_key_hex) return { ok: false, error: "vault init missing session key" };
      this.session = {
        unlockKeyHex: res.unlock_key_hex,
        vaultId: res.vault_id, deviceId: res.device_id, routeIdHex: null,
      };
      this.deps.clearRelayError();
      await this.connectIfConfigured(relayUrl, res.state_blob);
      return {
        ok: true, vault_id: res.vault_id, device_id: res.device_id,
        secret_key: res.secret_key, recovery_key_id: res.recovery_key_id, recovery_words: res.recovery_words,
      };
    });
  }

  private static maxUpdatedAt(res: { max_updated_at?: number }): number {
    return typeof res.max_updated_at === "number" && Number.isFinite(res.max_updated_at) ? res.max_updated_at : 0;
  }

  private async bumpWatermark(vaultId: string, maxTs: number): Promise<void> {
    const st = await this.deps.storage.load();
    const next = st.lastVaultId === vaultId ? Math.max(st.lastMaxUpdatedAt, maxTs) : maxTs;
    await this.deps.storage.setWatermark(vaultId, next);
  }

  private async commitVerifiedImport(
    stateBlob: string, unlockKeyHex: string,
    res: { vault_id: string; device_id: string; items: VaultItemOverview[]; max_updated_at?: number }, vaultName?: string,
  ): Promise<Record<string, unknown>> {
    await this.writeStateBlob(stateBlob);
    const st = await this.deps.storage.load();
    if (vaultName?.trim()) await this.deps.storage.setMeta(vaultName.trim(), st.relayUrl);
    await this.deps.storage.setWatermark(res.vault_id, VaultManager.maxUpdatedAt(res));
    await this.deps.storage.setPendingImport(null);
    this.deps.disconnectRelay(true);
    this.session = { unlockKeyHex, vaultId: res.vault_id, deviceId: res.device_id, routeIdHex: null };
    this.deps.clearRelayError();
    await this.log("vault", "vault_imported");
    await this.connectIfConfigured(st.relayUrl, stateBlob);
    return { ok: true, pending: false, imported: true, vault_id: res.vault_id, device_id: res.device_id, items: res.items };
  }

  importBlob(req: Extract<PopupRequest, { type: "import_blob" }>): Promise<Record<string, unknown>> {
    return this.withVaultLock(async () => {
      const blob = req.stateBlob.trim();
      if (blob.length > MAX_STATE_BLOB_HEX) return { ok: false, error: "encrypted snapshot exceeds maximum size" };
      if (!isValidStateBlobHex(blob)) return { ok: false, error: "invalid encrypted snapshot hex" };
      const normalized = blob.toLowerCase();
      const hasExplicit = req.password !== undefined || req.secretKey !== undefined;
      let res: UnlockListResp;
      if (hasExplicit) {
        const password = req.password ?? "";
        const secretKey = (req.secretKey ?? "").trim();
        if (!password || !secretKey) return { ok: false, error: "password and secret key are required to import" };
        res = this.callUnlockList(await this.deps.wasm(), password, secretKey, normalized);
      } else if (this.session) {
        res = this.callUnlockListWithKey(await this.deps.wasm(), this.session.unlockKeyHex, normalized);
      } else {
        const name = req.vaultName?.trim();
        await this.deps.storage.setPendingImport(
          name ? { stateBlob: normalized, vaultName: name } : { stateBlob: normalized },
        );
        await this.log("vault", "pending_import_staged");
        return { ok: true, pending: true };
      }
      if (!res.ok || !res.unlock_key_hex) return { ok: false, error: res.error ?? "import authentication failed" };
      const cur = await this.deps.storage.load();
      const incomingMax = VaultManager.maxUpdatedAt(res);
      if (cur.stateBlob && cur.lastVaultId === res.vault_id && incomingMax < cur.lastMaxUpdatedAt && !req.allowRollback) {
        return { ok: false, error: "import snapshot is older than current vault state (rollback rejected)" };
      }
      return this.commitVerifiedImport(normalized, res.unlock_key_hex, res, req.vaultName);
    });
  }

  unlock(req: Extract<PopupRequest, { type: "unlock" }>): Promise<Record<string, unknown>> {
    return this.withVaultLock(async () => {
      const persisted = await this.deps.storage.load();
      const secretKey = req.secretKey.trim();
      const core = await this.deps.wasm();
      if (persisted.pendingImport) {
        const pending = persisted.pendingImport;
        if (!isValidStateBlobHex(pending.stateBlob)) {
          await this.deps.storage.setPendingImport(null);
          if (!persisted.stateBlob) return { ok: false, error: "invalid staged encrypted snapshot" };
        } else {
          const pRes = this.callUnlockList(core, req.password, secretKey, pending.stateBlob);
          if (pRes.ok && pRes.unlock_key_hex) {
            const incomingMax = VaultManager.maxUpdatedAt(pRes);
            if (persisted.stateBlob && persisted.lastVaultId === pRes.vault_id && incomingMax < persisted.lastMaxUpdatedAt) {
              await this.deps.storage.setPendingImport(null);
              return { ok: false, error: "staged import snapshot is older than current vault state (rollback rejected)" };
            }
            return this.commitVerifiedImport(pending.stateBlob, pRes.unlock_key_hex, pRes, pending.vaultName);
          }
          if (!persisted.stateBlob) return { ok: false, error: pRes.error ?? "unlock failed" };
        }
      }
      if (!persisted.stateBlob) return { ok: false, error: "vault not initialized" };
      const res = this.callUnlockList(core, req.password, secretKey, persisted.stateBlob);
      if (!res.ok || !res.unlock_key_hex) return { ok: false, error: res.error ?? "unlock failed" };
      if (persisted.pendingImport) await this.deps.storage.setPendingImport(null);
      await this.bumpWatermark(res.vault_id, VaultManager.maxUpdatedAt(res));
      this.session = { unlockKeyHex: res.unlock_key_hex, vaultId: res.vault_id, deviceId: res.device_id, routeIdHex: null };
      this.deps.clearRelayError();
      await this.log("vault", "Vault unlocked");
      await this.connectIfConfigured(persisted.relayUrl, persisted.stateBlob);
      return { ok: true, vault_id: res.vault_id, device_id: res.device_id, items: res.items };
    });
  }

  list(query: string): Promise<Record<string, unknown>> {
    return this.withVaultLock(async () => {
      const s = this.requireSession();
      const core = await this.deps.wasm();
      const blob = await this.requireBlob();
      if (this.session !== s) return { ok: false, error: "vault is locked" };
      const res = this.callUnlockListWithKey(core, s.unlockKeyHex, blob);
      if (!res.ok) return { ok: false, error: res.error ?? "list failed" };
      const trimmed = query.trim();
      if (!trimmed) return { ok: true, vault_id: res.vault_id, device_id: res.device_id, items: res.items };
      const filtered = res.items.filter((item) => {
        const m = core.call<WasmResponse & { matched: boolean }>({
          op: "approval_match", query: trimmed, title: item.title,
          username: item.username, url: item.url, tags: item.tags,
        });
        return m.ok && m.matched;
      });
      return { ok: true, vault_id: res.vault_id, device_id: res.device_id, items: filtered };
    });
  }

  getInventoryHashes(): Promise<string[]> {
    return this.withVaultLock(async () => {
      const s = this.session;
      if (!s) return [];
      const persisted = await this.deps.storage.load();
      if (!persisted.stateBlob) return [];
      const res = (await this.deps.wasm()).call<WasmResponse & { hashes: string[] }>({
        op: "vault_inventory", unlock_key_hex: s.unlockKeyHex, state_blob: persisted.stateBlob,
      });
      if (!res.ok) throw new Error(res.error ?? "inventory failed");
      return res.hashes;
    });
  }

  exportRecords(hashes?: string[]): Promise<SyncRecord[]> {
    return this.withVaultLock(async () => {
      const s = this.session;
      if (!s) return [];
      const persisted = await this.deps.storage.load();
      if (!persisted.stateBlob) return [];
      const req: Record<string, unknown> = {
        op: "vault_export_records", unlock_key_hex: s.unlockKeyHex, state_blob: persisted.stateBlob,
      };
      if (hashes !== undefined) req.hashes = hashes;
      const res = (await this.deps.wasm()).call<WasmResponse & { records: SyncRecord[] }>(req);
      if (!res.ok) throw new Error(res.error ?? "export records failed");
      return res.records;
    });
  }

  importRecords(records: SyncRecord[]): Promise<ImportRecordsResult> {
    return this.withVaultLock(async () => {
      if (records.length === 0) return { added: 0, updated: 0, skipped: 0 };
      const s = this.requireSession();
      const res = (await this.deps.wasm()).call<
        WasmResponse & ImportRecordsResult & { state_blob: string; max_updated_at?: number }
      >({
        op: "vault_import_records", unlock_key_hex: s.unlockKeyHex,
        state_blob: await this.requireBlob(), records, nonce_hex: randomHex(24),
      });
      if (!res.ok) throw new Error(res.error ?? "import records failed");
      if (res.added > 0 || res.updated > 0) {
        await this.writeStateBlob(res.state_blob);
        if (typeof res.max_updated_at === "number") await this.bumpWatermark(s.vaultId, res.max_updated_at);
      }
      return { added: res.added, updated: res.updated, skipped: res.skipped };
    });
  }

  private mutateItem(
    payload: Record<string, unknown>,
    verb: "added" | "edited" | "deleted",
    failMsg: string,
  ): Promise<Record<string, unknown>> {
    return this.withVaultLock(async () => {
      const s = this.requireSession();
      const core = await this.deps.wasm();
      const res = core.call<MutateResp>({
        ...payload, unlock_key_hex: s.unlockKeyHex,
        state_blob: await this.requireBlob(), nonce_hex: randomHex(24),
      });
      if (!res.ok) return { ok: false, error: res.error ?? failMsg };
      await this.writeStateBlob(res.state_blob);
      const fallbackTs = typeof payload.now_ms === "number" ? payload.now_ms : Math.floor(this.deps.now());
      await this.bumpWatermark(s.vaultId, res.max_updated_at ?? fallbackTs);
      await this.log("item", `item_${verb} (${res.id.slice(0, 8)})`);
      return { ok: true, id: res.id };
    });
  }

  add(req: Extract<PopupRequest, { type: "add" }>): Promise<Record<string, unknown>> {
    return this.mutateItem({
      op: "vault_add", item_id_hex: randomHex(16), title: req.title, username: req.username,
      password_val: req.passwordVal, url: req.url, notes: req.notes,
      template: req.template ?? "login", tags: req.tags ?? [], now_ms: Math.floor(this.deps.now()),
    }, "added", "add failed");
  }

  get(id: string): Promise<Record<string, unknown>> {
    return this.withVaultLock(async () => {
      const s = this.requireSession();
      const core = await this.deps.wasm();
      const blob = await this.requireBlob();
      if (this.session !== s) return { ok: false, error: "vault is locked" };
      return core.call({
        op: "vault_get", unlock_key_hex: s.unlockKeyHex,
        state_blob: blob, id,
      }) as unknown as Record<string, unknown>;
    });
  }

  edit(req: Extract<PopupRequest, { type: "edit" }>): Promise<Record<string, unknown>> {
    const payload: Record<string, unknown> = { op: "vault_edit", id: req.id };
    if (req.title !== undefined) payload.title = req.title;
    if (req.username !== undefined) payload.username = req.username;
    if (req.passwordVal !== undefined) payload.password_val = req.passwordVal;
    if (req.url !== undefined) payload.url = req.url;
    if (req.notes !== undefined) payload.notes = req.notes;
    if (req.template !== undefined) payload.template = req.template;
    if (req.tags !== undefined) payload.tags = req.tags;
    payload.now_ms = Math.floor(this.deps.now());
    return this.mutateItem(payload, "edited", "edit failed");
  }

  del(id: string): Promise<Record<string, unknown>> {
    return this.mutateItem({ op: "vault_delete", id, now_ms: Math.floor(this.deps.now()) }, "deleted", "delete failed");
  }

  async savePairedDevice(device: PairedDevice): Promise<void> {
    await this.withVaultLock(async () => {
      const st = await this.deps.storage.load();
      const next = [device, ...st.pairedDevices.filter((d) => d.roomIdHex !== device.roomIdHex)];
      await this.deps.storage.setDevices(next);
    });
  }

  pairParse(uri: string, label: string): Promise<Record<string, unknown>> {
    return this.withVaultLock(async () => {
      const parsed = (await this.deps.wasm()).call<WasmResponse & {
        version: number; room_id_hex: string; psk_hex: string; relay_hint: string; host_pk_hash_hex: string;
      }>({ op: "qr_parse", uri: uri.trim() });
      if (!parsed.ok) return { ok: false, error: parsed.error ?? "invalid pairing URI" };
      const st = await this.deps.storage.load();
      const device: PairedDevice = {
        id: randomHex(8), label: label.trim() || `Peer ${parsed.host_pk_hash_hex.slice(0, 8)}`,
        roomIdHex: parsed.room_id_hex, relayHint: parsed.relay_hint,
        hostPkHashHex: parsed.host_pk_hash_hex, pairedAt: this.deps.now(),
      };
      await this.deps.storage.setDevices([device, ...st.pairedDevices.filter((d) => d.roomIdHex !== device.roomIdHex)]);
      await this.log("pair", `Paired room ${parsed.room_id_hex.slice(0, 8)}`);
      const relay = parsed.relay_hint && isValidRelayUrl(parsed.relay_hint) ? parsed.relay_hint : st.relayUrl;
      await this.connectIfConfigured(relay, st.stateBlob ?? undefined);
      return {
        ok: true, device, version: parsed.version, room_id_hex: parsed.room_id_hex,
        relay_hint: parsed.relay_hint, host_pk_hash_hex: parsed.host_pk_hash_hex,
      };
    });
  }

  removeDevice(id: string): Promise<Record<string, unknown>> {
    return this.withVaultLock(async () => {
      const st = await this.deps.storage.load();
      const removed = st.pairedDevices.find((d) => d.id === id);
      const next = st.pairedDevices.filter((d) => d.id !== id);
      await this.deps.storage.setDevices(next);
      if (removed) this.deps.onDeviceRemoved?.(removed);
      await this.log("pair", "Removed paired device record");
      return { ok: true, pairedDevices: next };
    });
  }

  saveSettings(vaultNameRaw: string, relayUrlRaw: string): Promise<Record<string, unknown>> {
    return this.withVaultLock(async () => {
      const relayUrl = relayUrlRaw.trim();
      const vaultName = vaultNameRaw.trim() || "Personal";
      if (!isValidRelayUrl(relayUrl)) return { ok: false, error: "relay URL must use ws:// or wss://" };
      await this.deps.storage.setMeta(vaultName, relayUrl);
      await this.log("vault", relayUrl ? "relay_updated" : "relay_cleared");
      this.deps.disconnectRelay(true);
      await this.connectIfConfigured(relayUrl);
      return { ok: true };
    });
  }

  resetVault(): Promise<Record<string, unknown>> {
    return this.withVaultLock(async () => {
      this.lockSession();
      this.deps.onVaultReset?.();
      await this.deps.storage.clearAll();
      return { ok: true };
    });
  }
}