/// Live protocol coordinator over `RelayTransport` + `WasmCore`.
/// Holds an ephemeral per-SW-RAM 32-byte `sessionKeyHex` (never persisted) to seal
/// CPace PAKE state and HPKE approval reply keys inside WASM calls.

import type { ActivityEntry, PairedDevice } from "./storage";
import { bytesToHex, hexToBytes, randomHex, type WasmResponse } from "./wasm";
import {
  DEFAULT_PROTOCOL_TIMEOUT_MS, TAG_CRED_DENY, TAG_CRED_GRANT, TAG_CRED_REQ,
  TAG_PAIR_INIT, TAG_PAIR_RESP, TAG_SYNC_INIT, TAG_SYNC_STEP,
  formatPeerId, parsePeerId,
  type ApprovalOutcome, type ApprovalRequestParams, type GrantResult,
  type PairCodeOptions, type PairCodeResult, type RelayForwardEvent,
  type RelayTransport, type SyncResult, type WasmCore,
} from "./types";

export interface SyncCoordinatorDeps {
  relay: RelayTransport;
  wasm: () => Promise<WasmCore>;
  onPaired?: (device: PairedDevice) => Promise<void>;
  onLog?: (kind: ActivityEntry["kind"], detail: string) => void | Promise<void>;
  getLocalHashes?: () => Promise<string[]>;
  now?: () => number;
  timeoutMs?: number;
}

interface PendingPair {
  msgHex: string; stateHex: string; roomIdHex: string; peerId: number; label: string;
  role: "initiator" | "responder"; resolve: (res: PairCodeResult) => void; reject: (err: Error) => void;
  timer: ReturnType<typeof setTimeout>;
}

interface PendingApproval {
  reqIdHex: string; ephSkSealedHex: string; approverEdPkHex: string;
  resolve: (res: ApprovalOutcome) => void; reject: (err: Error) => void; timer: ReturnType<typeof setTimeout>;
}

interface PendingSync {
  routeKeyHex: string; localHashes: string[];
  resolve: (res: SyncResult) => void; reject: (err: Error) => void; timer: ReturnType<typeof setTimeout>;
}

function ctHexEq(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

function packSealed(tag: number, enc: Uint8Array, ct: Uint8Array): Uint8Array {
  const out = new Uint8Array(3 + enc.length + ct.length);
  out[0] = tag;
  new DataView(out.buffer).setUint16(1, enc.length, true);
  out.set(enc, 3);
  out.set(ct, 3 + enc.length);
  return out;
}

function unpackTaggedSealed(inner: Uint8Array): { reqIdHex: string; encHex: string; ctHex: string } | null {
  if (inner.length < 19) return null;
  const encLen = new DataView(inner.buffer, inner.byteOffset, inner.byteLength).getUint16(17, true);
  if (inner.length < 19 + encLen) return null;
  return {
    reqIdHex: bytesToHex(inner.subarray(1, 17)),
    encHex: bytesToHex(inner.subarray(19, 19 + encLen)),
    ctHex: bytesToHex(inner.subarray(19 + encLen)),
  };
}

function syncAadHex(tag: number, routeIdHex: string): string {
  return `646273796e63${tag.toString(16).padStart(2, "0")}${routeIdHex}`;
}

export class SyncCoordinator {
  private readonly deps: SyncCoordinatorDeps;
  private readonly sessionKeyHex = randomHex(32);
  private readonly now: () => number;
  private readonly defaultTimeoutMs: number;
  private readonly pendingPairs = new Map<string, PendingPair>();
  private readonly pendingApprovals = new Map<string, PendingApproval>();
  private readonly pendingSyncs = new Map<number, PendingSync>();
  private readonly routeKeys = new Map<number, string>();

  constructor(deps: SyncCoordinatorDeps) {
    this.deps = deps;
    this.now = deps.now ?? (() => Date.now());
    this.defaultTimeoutMs = deps.timeoutMs ?? DEFAULT_PROTOCOL_TIMEOUT_MS;
  }

  setRouteKey(peerIdHex: string, routeKeyHex: string): void {
    this.routeKeys.set(parsePeerId(peerIdHex), routeKeyHex);
  }

  getRouteKey(peerIdHex: string): string | undefined {
    try { return this.routeKeys.get(parsePeerId(peerIdHex)); } catch { return undefined; }
  }

  clearPending(reason = "cancelled"): void {
    const drop = <K, V extends { timer: ReturnType<typeof setTimeout>; reject: (e: Error) => void }>(m: Map<K, V>) => {
      for (const v of m.values()) { clearTimeout(v.timer); v.reject(new Error(reason)); }
      m.clear();
    };
    drop(this.pendingPairs);
    drop(this.pendingApprovals);
    drop(this.pendingSyncs);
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
      rand_hex: randomHex(32), session_key_hex: this.sessionKeyHex,
    });
    if (!started.ok) throw new Error(started.error ?? "cpace start failed");

    const prev = this.pendingPairs.get(parsed.room_id_hex);
    if (prev) { clearTimeout(prev.timer); this.pendingPairs.delete(parsed.room_id_hex); }
    const timeoutMs = opts.timeoutMs ?? this.defaultTimeoutMs;

    return new Promise<PairCodeResult>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pendingPairs.delete(parsed.room_id_hex);
        reject(new Error("pairing timed out"));
      }, timeoutMs);
      this.pendingPairs.set(parsed.room_id_hex, {
        msgHex: started.msg_hex, stateHex: started.state_hex, roomIdHex: parsed.room_id_hex,
        peerId, label: (opts.label ?? "").trim(), role, resolve, reject, timer,
      });
      if (role === "initiator") {
        const frame = new Uint8Array(49);
        frame[0] = TAG_PAIR_INIT;
        frame.set(hexToBytes(parsed.room_id_hex), 1);
        frame.set(hexToBytes(started.msg_hex), 17);
        if (!this.deps.relay.forward(peerId, frame)) {
          clearTimeout(timer);
          this.pendingPairs.delete(parsed.room_id_hex);
          reject(new Error("relay not connected"));
        }
      }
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
    if (!this.deps.relay.forward(peerId, frame)) throw new Error("relay not connected");
    await this.deps.onLog?.("ask", `ask_sent (${sealed.req_id_hex.slice(0, 8)})`);

    return new Promise<ApprovalOutcome>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pendingApprovals.delete(sealed.req_id_hex);
        reject(new Error("approval request timed out"));
      }, params.timeoutMs ?? this.defaultTimeoutMs);
      this.pendingApprovals.set(sealed.req_id_hex, {
        reqIdHex: sealed.req_id_hex, ephSkSealedHex: sealed.eph_sk_sealed_hex,
        approverEdPkHex: params.approverEdPkHex, resolve, reject, timer,
      });
    });
  }

  async syncWithPeer(peerIdHex: string, routeKeyHex: string, localHashes: string[]): Promise<SyncResult> {
    const peerId = parsePeerId(peerIdHex);
    const core = await this.deps.wasm();
    const init = core.call<WasmResponse & { msg_hex: string }>({ op: "rbsr_init", hashes: localHashes });
    if (!init.ok) throw new Error(init.error ?? "rbsr init failed");

    const routeId = this.deps.relay.getActiveRouteHex() ?? "00".repeat(32);
    const frame = this.sealSyncFrame(core, TAG_SYNC_INIT, routeKeyHex, routeId, init.msg_hex);
    if (!this.deps.relay.forward(peerId, frame)) throw new Error("relay not connected");

    return new Promise<SyncResult>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pendingSyncs.delete(peerId);
        reject(new Error("sync timed out"));
      }, this.defaultTimeoutMs);
      this.pendingSyncs.set(peerId, { routeKeyHex, localHashes, resolve, reject, timer });
    });
  }

  async handleForward(ev: RelayForwardEvent): Promise<void> {
    const tag = ev.inner[0];
    if (tag === TAG_PAIR_INIT) return this.onPairFrame(ev, "responder", 49);
    if (tag === TAG_PAIR_RESP) return this.onPairFrame(ev, "initiator", 81);
    if (tag === TAG_CRED_GRANT) return this.onCredReply(ev, "grant");
    if (tag === TAG_CRED_DENY) return this.onCredReply(ev, "deny");
    if (tag === TAG_SYNC_INIT) return this.onSyncInit(ev);
    if (tag === TAG_SYNC_STEP) return this.onSyncStep(ev);
  }

  private async onPairFrame(ev: RelayForwardEvent, role: "initiator" | "responder", wantLen: number): Promise<void> {
    if (ev.inner.length !== wantLen) return;
    const roomIdHex = bytesToHex(ev.inner.subarray(1, 17));
    const peerMsgHex = bytesToHex(ev.inner.subarray(17, 49));
    const pending = this.pendingPairs.get(roomIdHex);
    if (!pending || pending.role !== role) return;
    if (pending.peerId !== 0 && pending.peerId !== ev.srcId) return;
    this.pendingPairs.delete(roomIdHex);
    clearTimeout(pending.timer);
    try {
      const isInit = role === "initiator";
      const fin = (await this.deps.wasm()).call<WasmResponse & {
        iskm_hex: string; confirm_hex: string; my_confirm_hex: string; peer_confirm_hex: string;
      }>({
        op: "cpace_finish", state_hex: pending.stateHex, session_key_hex: this.sessionKeyHex,
        peer_msg_hex: peerMsgHex, is_initiator: isInit,
      });
      if (!fin.ok) throw new Error(fin.error ?? "cpace finish failed");
      if (isInit) {
        const peerMacHex = bytesToHex(ev.inner.subarray(49, 81));
        if (!ctHexEq(peerMacHex, fin.peer_confirm_hex)) throw new Error("pairing confirmation mismatch");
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
      if (ev.srcId !== 0) this.routeKeys.set(ev.srcId, routeKeyHex);
      const device: PairedDevice = {
        id: randomHex(8), label: pending.label || `Peer ${peerIdHex}`, roomIdHex, relayHint: "",
        hostPkHashHex: fin.confirm_hex, confirmHex: fin.confirm_hex, peerIdHex, pairedAt: this.now(),
      };
      await this.deps.onPaired?.(device);
      await this.deps.onLog?.("pair", `pair_verified (${roomIdHex.slice(0, 8)})`);
      pending.resolve({ device, confirmHex: fin.confirm_hex, routeKeyHex });
    } catch (err) {
      pending.reject(err instanceof Error ? err : new Error(String(err)));
    }
  }

  private async onCredReply(ev: RelayForwardEvent, kind: "grant" | "deny"): Promise<void> {
    const parsed = unpackTaggedSealed(ev.inner);
    if (!parsed) return;
    const pending = this.pendingApprovals.get(parsed.reqIdHex);
    if (!pending) return;
    this.pendingApprovals.delete(parsed.reqIdHex);
    clearTimeout(pending.timer);
    const core = await this.deps.wasm();
    if (kind === "grant") {
      const res = core.call<WasmResponse & GrantResult>({
        op: "ask_open_grant", eph_sk_sealed_hex: pending.ephSkSealedHex, session_key_hex: this.sessionKeyHex,
        enc_hex: parsed.encHex, ct_hex: parsed.ctHex, expected_req_id_hex: pending.reqIdHex,
        approver_ed_pk_hex: pending.approverEdPkHex, now_secs: Math.floor(this.now() / 1000),
      });
      if (!res.ok) return pending.reject(new Error(res.error ?? "grant verification failed"));
      await this.deps.onLog?.("ask", `ask_granted (${pending.reqIdHex.slice(0, 8)})`);
      pending.resolve({ kind: "grant", grant: res });
      return;
    }
    const res = core.call<WasmResponse & { req_id_hex: string; reason: string }>({
      op: "ask_open_deny", eph_sk_sealed_hex: pending.ephSkSealedHex, session_key_hex: this.sessionKeyHex,
      enc_hex: parsed.encHex, ct_hex: parsed.ctHex,
    });
    if (!res.ok) return pending.reject(new Error(res.error ?? "deny open failed"));
    await this.deps.onLog?.("ask", `ask_denied (${pending.reqIdHex.slice(0, 8)})`);
    pending.resolve({ kind: "deny", reqIdHex: res.req_id_hex, reason: res.reason });
  }

  private sealSyncFrame(core: WasmCore, tag: number, keyHex: string, routeId: string, ptHex: string): Uint8Array {
    const nonceHex = randomHex(24);
    const sealed = core.call<WasmResponse & { ct_hex: string }>({
      op: "sync_seal_frame", key_hex: keyHex, nonce_hex: nonceHex,
      aad_hex: syncAadHex(tag, routeId), plaintext_hex: ptHex,
    });
    if (!sealed.ok) throw new Error(sealed.error ?? "sync seal failed");
    const ct = hexToBytes(sealed.ct_hex);
    const out = new Uint8Array(25 + ct.length);
    out[0] = tag;
    out.set(hexToBytes(nonceHex), 1);
    out.set(ct, 25);
    return out;
  }

  private openSyncFrame(core: WasmCore, tag: number, keyHex: string, routeId: string, inner: Uint8Array): string | null {
    if (inner.length < 26) return null;
    const res = core.call<WasmResponse & { plaintext_hex: string }>({
      op: "sync_open_frame", key_hex: keyHex, nonce_hex: bytesToHex(inner.subarray(1, 25)),
      aad_hex: syncAadHex(tag, routeId), ct_hex: bytesToHex(inner.subarray(25)),
    });
    return res.ok ? res.plaintext_hex : null;
  }

  private async onSyncInit(ev: RelayForwardEvent): Promise<void> {
    const keyHex = this.routeKeys.get(ev.srcId);
    if (!keyHex) return;
    const core = await this.deps.wasm();
    const ptHex = this.openSyncFrame(core, TAG_SYNC_INIT, keyHex, ev.routeIdHex, ev.inner);
    if (!ptHex) return;
    const step = core.call<WasmResponse & { next_hex: string; we_want: string[]; peer_missing: string[] }>({
      op: "rbsr_step", hashes: (await this.deps.getLocalHashes?.()) ?? [], incoming_hex: ptHex,
    });
    if (!step.ok) return;
    this.deps.relay.forward(ev.srcId, this.sealSyncFrame(core, TAG_SYNC_STEP, keyHex, ev.routeIdHex, step.next_hex));
    await this.deps.onLog?.("sync", `sync_step want=${step.we_want.length} missing=${step.peer_missing.length}`);
  }

  private async onSyncStep(ev: RelayForwardEvent): Promise<void> {
    const pending = this.pendingSyncs.get(ev.srcId);
    if (!pending) return;
    this.pendingSyncs.delete(ev.srcId);
    clearTimeout(pending.timer);
    const core = await this.deps.wasm();
    const ptHex = this.openSyncFrame(core, TAG_SYNC_STEP, pending.routeKeyHex, ev.routeIdHex, ev.inner);
    if (!ptHex) return pending.reject(new Error("sync frame authentication failed"));
    const step = core.call<WasmResponse & {
      deferred_count: number; we_want: string[]; peer_missing: string[]; done: boolean;
    }>({ op: "rbsr_step", hashes: pending.localHashes, incoming_hex: ptHex });
    if (!step.ok) return pending.reject(new Error(step.error ?? "rbsr step failed"));
    await this.deps.onLog?.("sync", `sync_done want=${step.we_want.length} missing=${step.peer_missing.length}`);
    pending.resolve({ weWant: step.we_want, peerMissing: step.peer_missing, done: step.done, deferredCount: step.deferred_count });
  }
}