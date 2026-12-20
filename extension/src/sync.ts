/// Live protocol coordinator over `RelayTransport` + `WasmCore`.
/// Holds an ephemeral per-SW-RAM 32-byte `sessionKeyHex` (never persisted) to seal
/// CPace PAKE state and HPKE approval reply keys inside WASM calls, and delegates
/// multi-round RBSR + CMT-4 record sync to `SyncTransferEngine`.

import type { ActivityEntry, PairedDevice } from "./storage";
import { bytesToHex, hexToBytes, randomHex, type WasmResponse } from "./wasm";
import {
  DEFAULT_PROTOCOL_TIMEOUT_MS, TAG_CRED_DENY, TAG_CRED_GRANT, TAG_CRED_REQ,
  TAG_PAIR_INIT, TAG_PAIR_RESP, TAG_SYNC_FETCH, TAG_SYNC_INIT, TAG_SYNC_PUSH, TAG_SYNC_STEP,
  formatPeerId, parsePeerId,
  type ApprovalOutcome, type ApprovalRequestParams, type GrantResult, type ImportRecordsResult,
  type PairCodeOptions, type PairCodeResult, type RelayForwardEvent,
  type RelayTransport, type SyncRecord, type SyncResult, type WasmCore,
} from "./types";
import {
  DIR_INIT, MAX_GRANT_BYTES, ctHexEq, generateSyncId, packGrantAck, packSealed, parseSyncHeader, toError, unpackGrantChunk, unpackSealed,
} from "./sync_wire";
import { SyncTransferEngine, buildSyncInitFrame, makeSyncSession, type SyncSession } from "./sync_session";

export interface SyncCoordinatorDeps {
  relay: RelayTransport;
  wasm: () => Promise<WasmCore>;
  onPaired?: (device: PairedDevice) => Promise<void>;
  onLog?: (kind: ActivityEntry["kind"], detail: string) => void | Promise<void>;
  getLocalHashes?: () => Promise<string[]>;
  exportRecords?: (hashes?: string[]) => Promise<SyncRecord[]>;
  importRecords?: (records: SyncRecord[]) => Promise<ImportRecordsResult>;
  now?: () => number;
  timeoutMs?: number;
  rbsrMaxRanges?: number;
  rbsrMaxBytes?: number;
}

interface PendingBase {
  reject: (err: Error) => void;
  timer: ReturnType<typeof setTimeout>;
  busy: boolean;
}

interface PendingPair extends PendingBase {
  msgHex: string; stateHex: string; roomIdHex: string; peerId: number; label: string;
  role: "initiator" | "responder"; resolve: (res: PairCodeResult) => void;
}

interface PendingApproval extends PendingBase {
  reqIdHex: string; ephSkSealedHex: string; approverEdPkHex: string;
  vaultIdHex: string; approverDeviceIdHex?: string;
  chunks?: Map<number, Uint8Array>; total?: number; encLen?: number; totalBytes?: number;
  resolve: (res: ApprovalOutcome) => void;
}

interface PendingSync extends SyncSession, PendingBase {
  isInit: true;
  peerId: number;
  resolve: (res: SyncResult) => void;
}

export class SyncCoordinator {
  private readonly deps: SyncCoordinatorDeps;
  private readonly sessionKeyHex = randomHex(32);
  private readonly now: () => number;
  private readonly defaultTimeoutMs: number;
  private readonly pendingPairs = new Map<string, PendingPair>();
  private readonly pendingApprovals = new Map<string, PendingApproval>();
  private readonly pendingSyncs = new Map<string, PendingSync>();
  private readonly activeSyncByPeer = new Map<number, string>();
  private readonly routeKeys = new Map<number, string>();
  private readonly routeKeyByRoom = new Map<string, string>();
  private readonly peerByRoom = new Map<string, number>();
  private readonly engine: SyncTransferEngine;

  constructor(deps: SyncCoordinatorDeps) {
    this.deps = deps;
    this.now = deps.now ?? (() => Date.now());
    this.defaultTimeoutMs = deps.timeoutMs ?? DEFAULT_PROTOCOL_TIMEOUT_MS;
    this.engine = new SyncTransferEngine({
      wasm: deps.wasm,
      forward: (peerId, inner) => deps.relay.forward(peerId, inner),
      getActiveRouteHex: () => deps.relay.getActiveRouteHex(),
      getRouteKey: (peerId) => this.routeKeys.get(peerId),
      getLocalHashes: deps.getLocalHashes,
      exportRecords: deps.exportRecords,
      importRecords: deps.importRecords,
      onLog: deps.onLog ? (kind, detail) => deps.onLog?.(kind, detail) : undefined,
      timeoutMs: this.defaultTimeoutMs,
      rbsrMaxRanges: deps.rbsrMaxRanges,
      rbsrMaxBytes: deps.rbsrMaxBytes,
    });
  }

  setRouteKey(peerIdHex: string, routeKeyHex: string): void {
    this.routeKeys.set(parsePeerId(peerIdHex), routeKeyHex);
  }

  getRouteKey(peerIdHex: string): string | undefined {
    try { return this.routeKeys.get(parsePeerId(peerIdHex)); } catch { return undefined; }
  }

  getRouteKeyForRoom(roomIdHex: string): string | undefined {
    return this.routeKeyByRoom.get(roomIdHex.trim().toLowerCase());
  }

  removeRouteKey(peerOrRoomId: string): void {
    const key = peerOrRoomId.trim().toLowerCase();
    if (!key) return;
    this.routeKeyByRoom.delete(key);
    let peerId = this.peerByRoom.get(key);
    if (peerId !== undefined) this.peerByRoom.delete(key);
    else try { peerId = parsePeerId(key); } catch { return; }
    this.evictPeer(peerId);
  }

  clearRouteKeys(): void {
    this.routeKeys.clear();
    this.routeKeyByRoom.clear();
    this.peerByRoom.clear();
    this.engine.clearResponders();
    for (const peerId of Array.from(this.activeSyncByPeer.keys())) this.evictPeer(peerId, "vault reset");
  }

  private evictPeer(peerId: number, reason = "device removed"): void {
    this.routeKeys.delete(peerId);
    for (const [room, pid] of this.peerByRoom) if (pid === peerId) this.peerByRoom.delete(room);
    const resp = this.engine.getResponder(peerId);
    if (resp) this.engine.dropResponder(peerId, resp);
    const syncId = this.activeSyncByPeer.get(peerId);
    if (syncId === undefined) return;
    const pending = this.pendingSyncs.get(syncId);
    if (pending) this.settleSync(pending, () => pending.reject(new Error(reason)));
    else this.activeSyncByPeer.delete(peerId);
  }

  clearPending(reason = "cancelled"): void {
    const drop = <K, V extends PendingBase>(m: Map<K, V>) => {
      const entries = Array.from(m.values());
      m.clear();
      for (const v of entries) { clearTimeout(v.timer); v.reject(new Error(reason)); }
    };
    drop(this.pendingPairs);
    drop(this.pendingApprovals);
    this.activeSyncByPeer.clear();
    drop(this.pendingSyncs);
    this.engine.clearResponders();
  }

  private settleSync(entry: PendingSync, finish: () => void): void {
    if (this.activeSyncByPeer.get(entry.peerId) === entry.syncIdHex) {
      this.activeSyncByPeer.delete(entry.peerId);
    }
    this.settlePending(this.pendingSyncs, entry.syncIdHex, entry, finish);
  }

  private settlePending<K, V extends PendingBase>(map: Map<K, V>, key: K, entry: V, finish: () => void): void {
    if (map.get(key) !== entry) return;
    map.delete(key);
    clearTimeout(entry.timer);
    finish();
  }

  private sendPending<K, V extends PendingBase>(
    map: Map<K, V>, key: K, timeoutMs: number, timeoutMsg: string,
    make: (timer: ReturnType<typeof setTimeout>) => V, send?: () => boolean,
  ): void {
    const prev = map.get(key);
    if (prev) {
      map.delete(key);
      clearTimeout(prev.timer);
      prev.reject(new Error("superseded by newer request"));
    }
    let entry!: V;
    const timer = setTimeout(() => {
      if (map.get(key) !== entry) return;
      map.delete(key);
      entry.reject(new Error(timeoutMsg));
    }, timeoutMs);
    entry = make(timer);
    map.set(key, entry);
    if (!send) return;
    let ok = false;
    try { ok = send(); } catch (err) {
      this.settlePending(map, key, entry, () => entry.reject(toError(err)));
      return;
    }
    if (!ok) this.settlePending(map, key, entry, () => entry.reject(new Error("relay not connected")));
  }

  private logQuietly(kind: ActivityEntry["kind"], detail: string): void {
    void Promise.resolve().then(() => this.deps.onLog?.(kind, detail)).catch(() => {});
  }

  async pairByCode(code: string, peerIdHex: string, opts: PairCodeOptions = {}): Promise<PairCodeResult> {
    const role = opts.role ?? "initiator";
    const peerId = role === "responder" && peerIdHex.trim() === "" ? 0 : parsePeerId(peerIdHex);
    const core = await this.deps.wasm();
    const parsed = core.call<WasmResponse & { room_id_hex: string; words_str: string }>({
      op: "pair_code_parse", code: code.trim(),
    });
    if (!parsed.ok) throw new Error(parsed.error ?? "invalid pairing code");

    const started = core.call<WasmResponse & { msg_hex: string; state_hex: string }>({
      op: "cpace_start", password: parsed.words_str, sid_hex: parsed.room_id_hex,
      rand_hex: randomHex(32), session_key_hex: this.sessionKeyHex, is_initiator: role === "initiator",
    });
    if (!started.ok) throw new Error(started.error ?? "cpace start failed");

    return new Promise<PairCodeResult>((resolve, reject) => {
      const send = role === "initiator" ? () => {
        const frame = new Uint8Array(49);
        frame[0] = TAG_PAIR_INIT;
        frame.set(hexToBytes(parsed.room_id_hex), 1);
        frame.set(hexToBytes(started.msg_hex), 17);
        return this.deps.relay.forward(peerId, frame);
      } : undefined;
      this.sendPending(
        this.pendingPairs, parsed.room_id_hex, opts.timeoutMs ?? this.defaultTimeoutMs, "pairing timed out",
        (timer) => ({
          msgHex: started.msg_hex, stateHex: started.state_hex, roomIdHex: parsed.room_id_hex,
          peerId, label: (opts.label ?? "").trim(), role, resolve, reject, timer, busy: false,
        }),
        send,
      );
    });
  }

  async requestApproval(params: ApprovalRequestParams): Promise<ApprovalOutcome> {
    const peerId = parsePeerId(params.peerIdHex);
    const core = await this.deps.wasm();
    const keygen = core.call<WasmResponse & { ask_sk_hex: string }>({ op: "ask_keygen", rand_hex: randomHex(32) });
    if (!keygen.ok) throw new Error(keygen.error ?? "ask keygen failed");

    const sealed = core.call<WasmResponse & {
      req_id_hex: string; eph_sk_sealed_hex: string; enc_hex: string; ct_hex: string;
    }>({
      op: "ask_seal_request", vault_id_hex: params.vaultIdHex, requester_device_id_hex: params.requesterDeviceIdHex,
      ask_sk_hex: keygen.ask_sk_hex, approver_kem_pk_hex: params.approverKemPkHex, session_key_hex: this.sessionKeyHex,
      query: params.query, item_id_hex: params.itemIdHex ?? null, reason: params.reason,
      now_secs: Math.floor(this.now() / 1000), ttl_secs: params.ttlSecs ?? 120, rand_hex: randomHex(96),
    });
    if (!sealed.ok) throw new Error(sealed.error ?? "ask seal failed");

    const frame = packSealed(TAG_CRED_REQ, hexToBytes(sealed.enc_hex), hexToBytes(sealed.ct_hex));
    return new Promise<ApprovalOutcome>((resolve, reject) => {
      let sent = false;
      this.sendPending(
        this.pendingApprovals, sealed.req_id_hex, params.timeoutMs ?? this.defaultTimeoutMs, "approval request timed out",
        (timer) => ({
          reqIdHex: sealed.req_id_hex, ephSkSealedHex: sealed.eph_sk_sealed_hex,
          approverEdPkHex: params.approverEdPkHex, vaultIdHex: params.vaultIdHex,
          approverDeviceIdHex: params.approverDeviceIdHex, resolve, reject, timer, busy: false,
        }),
        () => { sent = this.deps.relay.forward(peerId, frame); return sent; },
      );
      if (sent) this.logQuietly("ask", `ask_sent (${sealed.req_id_hex.slice(0, 8)})`);
    });
  }

  async syncWithPeer(
    peerIdHex: string, routeKeyHex: string, localHashes: string[], timeoutMs?: number,
  ): Promise<SyncResult> {
    const peerId = parsePeerId(peerIdHex);
    const core = await this.deps.wasm();
    const routeId = this.deps.relay.getActiveRouteHex() ?? "00".repeat(32);
    const syncIdHex = generateSyncId();
    const frame = buildSyncInitFrame(
      core, routeKeyHex, routeId, syncIdHex, localHashes, this.engine.nextTxSeq(peerId, DIR_INIT),
    );
    return new Promise<SyncResult>((resolve, reject) => {
      const prevId = this.activeSyncByPeer.get(peerId);
      if (prevId !== undefined) {
        const prev = this.pendingSyncs.get(prevId);
        if (prev) this.settleSync(prev, () => prev.reject(new Error("superseded by newer request")));
        else this.activeSyncByPeer.delete(peerId);
      }
      this.activeSyncByPeer.set(peerId, syncIdHex);
      const rejectAndClear = (err: Error) => {
        if (this.activeSyncByPeer.get(peerId) === syncIdHex) this.activeSyncByPeer.delete(peerId);
        reject(err);
      };
      this.sendPending(
        this.pendingSyncs, syncIdHex, timeoutMs ?? this.defaultTimeoutMs, "sync timed out",
        (timer) => ({
          ...makeSyncSession(true, routeKeyHex, routeId, syncIdHex, [...localHashes], 0n, timer),
          isInit: true as const, peerId, resolve, reject: rejectAndClear, busy: false,
        }),
        () => this.deps.relay.forward(peerId, frame),
      );
    });
  }

  async handleForward(ev: RelayForwardEvent): Promise<void> {
    const tag = ev.inner[0];
    if (tag === TAG_PAIR_INIT) return this.onPairFrame(ev, "responder", 49);
    if (tag === TAG_PAIR_RESP) return this.onPairFrame(ev, "initiator", 81);
    if (tag === TAG_CRED_GRANT) return this.onCredReply(ev, "grant");
    if (tag === TAG_CRED_DENY) return this.onCredReply(ev, "deny");
    if (tag === TAG_SYNC_INIT) return this.engine.enqueue(ev.srcId, "r", () => this.engine.onInit(ev));
    if (tag === TAG_SYNC_STEP || tag === TAG_SYNC_FETCH || tag === TAG_SYNC_PUSH) {
      const hdr = parseSyncHeader(ev.inner);
      if (!hdr) return;
      const bucket = hdr.dir === DIR_INIT ? "r" : "i";
      return this.engine.enqueue(ev.srcId, bucket, () => this.onSyncMsg(ev, tag, bucket, hdr.syncIdHex));
    }
  }

  private async onSyncMsg(ev: RelayForwardEvent, tag: number, bucket: "i" | "r", syncIdHex: string): Promise<void> {
    if (bucket === "i") {
      const pending = this.pendingSyncs.get(syncIdHex);
      if (!pending || pending.peerId !== ev.srcId || this.activeSyncByPeer.get(ev.srcId) !== syncIdHex) return;
      try {
        await this.engine.processMessage(
          ev, tag, pending, () => this.pendingSyncs.get(syncIdHex) === pending,
          async (result) => {
            await this.deps.onLog?.("sync", `sync_done fetched=${result.fetched} pushed=${result.pushed} rounds=${result.rounds}`);
            this.settleSync(pending, () => pending.resolve(result));
          },
        );
      } catch (err) {
        this.settleSync(pending, () => pending.reject(toError(err)));
      }
      return;
    }
    const resp = this.engine.getResponder(ev.srcId);
    if (!resp || resp.syncIdHex !== syncIdHex) return;
    try {
      await this.engine.processMessage(
        ev, tag, resp, () => this.engine.getResponder(ev.srcId) === resp,
        async (result) => {
          await this.deps.onLog?.("sync", `sync_done fetched=${result.fetched} pushed=${result.pushed} rounds=${result.rounds}`);
        },
      );
    } catch (err) {
      this.engine.dropResponder(ev.srcId, resp);
      this.logQuietly("error", `sync failed: ${toError(err).message}`);
    }
  }

  private async onPairFrame(ev: RelayForwardEvent, role: "initiator" | "responder", wantLen: number): Promise<void> {
    if (ev.inner.length !== wantLen) return;
    const roomIdHex = bytesToHex(ev.inner.subarray(1, 17));
    const peerMsgHex = bytesToHex(ev.inner.subarray(17, 49));
    const pending = this.pendingPairs.get(roomIdHex);
    if (!pending || pending.role !== role || pending.busy) return;
    if (pending.peerId !== 0 && pending.peerId !== ev.srcId) return;
    pending.busy = true;
    try {
      const isInit = role === "initiator";
      const core = await this.deps.wasm();
      if (this.pendingPairs.get(roomIdHex) !== pending) return;
      const fin = core.call<WasmResponse & {
        iskm_hex: string; confirm_hex: string; my_confirm_hex: string; peer_confirm_hex: string;
      }>({
        op: "cpace_finish", state_hex: pending.stateHex, session_key_hex: this.sessionKeyHex,
        peer_msg_hex: peerMsgHex, is_initiator: isInit,
      });
      if (!fin.ok) throw new Error(fin.error ?? "cpace finish failed");
      if (isInit) {
        if (!ctHexEq(bytesToHex(ev.inner.subarray(49, 81)), fin.peer_confirm_hex)) {
          throw new Error("pairing confirmation mismatch");
        }
      } else {
        const resp = new Uint8Array(81);
        resp[0] = TAG_PAIR_RESP;
        resp.set(hexToBytes(roomIdHex), 1);
        resp.set(hexToBytes(pending.msgHex), 17);
        resp.set(hexToBytes(fin.my_confirm_hex), 49);
        this.deps.relay.forward(ev.srcId, resp);
      }
      const routeKeyHex = fin.iskm_hex.slice(0, 64);
      const peerIdHex = formatPeerId(ev.srcId);
      if (ev.srcId !== 0) {
        this.routeKeys.set(ev.srcId, routeKeyHex);
        this.routeKeyByRoom.set(roomIdHex.toLowerCase(), routeKeyHex);
        this.peerByRoom.set(roomIdHex.toLowerCase(), ev.srcId);
      }
      const device: PairedDevice = {
        id: randomHex(8), label: pending.label || `Peer ${peerIdHex}`, roomIdHex, relayHint: "",
        hostPkHashHex: fin.confirm_hex, confirmHex: fin.confirm_hex, peerIdHex, pairedAt: this.now(),
      };
      await this.deps.onPaired?.(device);
      await this.deps.onLog?.("pair", `pair_verified (${roomIdHex.slice(0, 8)})`);
      this.settlePending(this.pendingPairs, roomIdHex, pending, () =>
        pending.resolve({ device, confirmHex: fin.confirm_hex, routeKeyHex }));
    } catch (err) {
      this.settlePending(this.pendingPairs, roomIdHex, pending, () => pending.reject(toError(err)));
    }
  }

  private async onCredReply(ev: RelayForwardEvent, kind: "grant" | "deny"): Promise<void> {
    if (kind === "deny") {
      const sealed = unpackSealed(ev.inner);
      if (!sealed) return;
      const core = await this.deps.wasm();
      for (const pending of Array.from(this.pendingApprovals.values())) {
        if (pending.busy || this.pendingApprovals.get(pending.reqIdHex) !== pending) continue;
        pending.busy = true;
        try {
          const res = core.call<WasmResponse & { req_id_hex: string; reason: string }>({
            op: "ask_open_deny",
            eph_sk_sealed_hex: pending.ephSkSealedHex, session_key_hex: this.sessionKeyHex,
            enc_hex: sealed.encHex, ct_hex: sealed.ctHex, expected_req_id_hex: pending.reqIdHex,
            approver_ed_pk_hex: pending.approverEdPkHex, expected_vault_id_hex: pending.vaultIdHex,
            ...(pending.approverDeviceIdHex !== undefined ? { expected_approver_device_id_hex: pending.approverDeviceIdHex } : {}),
          });
          if (!res.ok) { pending.busy = false; continue; }
          await this.deps.onLog?.("ask", `ask_denied (${pending.reqIdHex.slice(0, 8)})`);
          this.settlePending(this.pendingApprovals, pending.reqIdHex, pending, () =>
            pending.resolve({ kind: "deny", reqIdHex: res.req_id_hex, reason: res.reason }));
          return;
        } catch (err) {
          this.settlePending(this.pendingApprovals, pending.reqIdHex, pending, () => pending.reject(toError(err)));
          return;
        }
      }
      return;
    }
    const decoded = unpackGrantChunk(ev.inner);
    if (!decoded.ok) {
      await this.deps.onLog?.("error", decoded.reason);
      return;
    }
    const chunk = decoded;
    const pending = this.pendingApprovals.get(chunk.reqIdHex);
    if (!pending || pending.busy) return;
    if (pending.total === undefined) {
      pending.total = chunk.total;
      pending.encLen = chunk.encLen;
      pending.totalBytes = 0;
      pending.chunks = new Map();
    } else if (pending.total !== chunk.total || pending.encLen !== chunk.encLen) {
      await this.deps.onLog?.("error", "grant chunk metadata mismatch");
      return;
    }
    if (!pending.chunks!.has(chunk.idx)) {
      const nextBytes = (pending.totalBytes ?? 0) + chunk.data.byteLength;
      if (nextBytes > MAX_GRANT_BYTES) {
        await this.deps.onLog?.("error", "grant payload exceeds max size");
        return;
      }
      pending.chunks!.set(chunk.idx, chunk.data.slice());
      pending.totalBytes = nextBytes;
    }
    // Acknowledge accepted chunks and retransmissions so CLI stop-and-wait advances.
    this.deps.relay.forward(ev.srcId, packGrantAck(chunk.reqIdHex, chunk.idx));
    if (pending.chunks!.size !== pending.total) return;
    const full = new Uint8Array(pending.totalBytes ?? 0);
    let off = 0;
    for (let i = 0; i < pending.total; i += 1) {
      const part = pending.chunks!.get(i)!;
      full.set(part, off);
      off += part.byteLength;
    }
    const encLen = pending.encLen ?? 0;
    if (full.byteLength < encLen) return;
    pending.busy = true;
    try {
      const core = await this.deps.wasm();
      if (this.pendingApprovals.get(chunk.reqIdHex) !== pending) return;
      const res = core.call<WasmResponse & GrantResult>({
        op: "ask_open_grant",
        eph_sk_sealed_hex: pending.ephSkSealedHex, session_key_hex: this.sessionKeyHex,
        enc_hex: bytesToHex(full.subarray(0, encLen)),
        ct_hex: bytesToHex(full.subarray(encLen)),
        expected_req_id_hex: pending.reqIdHex,
        approver_ed_pk_hex: pending.approverEdPkHex, expected_vault_id_hex: pending.vaultIdHex,
        ...(pending.approverDeviceIdHex !== undefined ? { expected_approver_device_id_hex: pending.approverDeviceIdHex } : {}),
        now_secs: Math.floor(this.now() / 1000),
      });
      if (!res.ok) throw new Error(res.error ?? "grant verification failed");
      await this.deps.onLog?.("ask", `ask_granted (${pending.reqIdHex.slice(0, 8)})`);
      this.settlePending(this.pendingApprovals, chunk.reqIdHex, pending, () =>
        pending.resolve({ kind: "grant", grant: res }));
    } catch (err) {
      this.settlePending(this.pendingApprovals, chunk.reqIdHex, pending, () => pending.reject(toError(err)));
    }
  }
}