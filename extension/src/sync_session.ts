/// Multi-round RBSR and encrypted `FETCH` (`0x52`) / `PUSH` (`0x53`) session state machine.

import { bytesToHex, hexToBytes, type WasmResponse } from "./wasm";
import {
  TAG_SYNC_FETCH, TAG_SYNC_INIT, TAG_SYNC_PUSH, TAG_SYNC_STEP,
  type ImportRecordsResult, type RelayForwardEvent, type SyncRecord, type SyncResult, type WasmCore,
} from "./types";
import {
  DIR_INIT, DIR_RESP, FETCH_FINAL, MAX_FETCH_HASHES, MAX_INIT_NONCES, MAX_PUSH_CHUNK_BYTES,
  MAX_SYNC_ROUNDS, PUSH_ACK, PUSH_FINAL, PUSH_STREAM_REPLY, STEP_DONE, STEP_HAS_MORE,
  STEP_WILL_FETCH, STEP_WILL_PUSH,
  decodeFetch, decodePush, decodeStep, encodeFetch, encodePushAck, encodeStep,
  openSyncFrame, packPushChunks, sealSyncFrame, toError,
} from "./sync_wire";

export interface SyncSession {
  isInit: boolean;
  routeKeyHex: string;
  routeIdHex: string;
  syncIdHex: string;
  localHashes: string[];
  dirOut: number;
  dirIn: number;
  rxSeq: bigint;
  rounds: number;
  deferredQueue: string[];
  weWant: Set<string>;
  peerMissing: Set<string>;
  requestedHashes: Set<string>;
  receivedHashes: Set<string>;
  rbsrDone: boolean;
  peerRbsrDone: boolean;
  needPullDone: boolean;
  needPushAck: boolean;
  needReplyAck: boolean;
  waitPeerPush: boolean;
  waitPeerFetch: boolean;
  fetched: number;
  pushed: number;
  added: number;
  updated: number;
  skipped: number;
  timer: ReturnType<typeof setTimeout>;
}

type RbsrStepResp = WasmResponse & {
  next_hex: string; deferred_count: number; deferred_ranges?: string[];
  we_want: string[]; peer_missing: string[]; done: boolean;
};

export interface SyncEngineHost {
  wasm: () => Promise<WasmCore>;
  forward: (peerId: number, inner: Uint8Array) => boolean;
  getActiveRouteHex: () => string | null;
  getRouteKey: (peerId: number) => string | undefined;
  getLocalHashes?: () => Promise<string[]>;
  exportRecords?: (hashes?: string[]) => Promise<SyncRecord[]>;
  importRecords?: (records: SyncRecord[]) => Promise<ImportRecordsResult>;
  onLog?: (kind: "sync" | "error", detail: string) => void | Promise<void>;
  timeoutMs: number;
  rbsrMaxRanges?: number;
  rbsrMaxBytes?: number;
}

export function makeSyncSession(
  isInit: boolean, routeKeyHex: string, routeIdHex: string, syncIdHex: string, localHashes: string[],
  rxSeq: bigint, timer: ReturnType<typeof setTimeout>,
): SyncSession {
  return {
    isInit, routeKeyHex, routeIdHex, syncIdHex, localHashes,
    dirOut: isInit ? DIR_INIT : DIR_RESP, dirIn: isInit ? DIR_RESP : DIR_INIT,
    rxSeq, rounds: 1, deferredQueue: [], weWant: new Set(), peerMissing: new Set(),
    requestedHashes: new Set(), receivedHashes: new Set(),
    rbsrDone: false, peerRbsrDone: false,
    needPullDone: false, needPushAck: false, needReplyAck: false,
    waitPeerPush: false, waitPeerFetch: false,
    fetched: 0, pushed: 0, added: 0, updated: 0, skipped: 0, timer,
  };
}

export function buildSyncInitFrame(
  core: WasmCore, routeKeyHex: string, routeId: string, syncIdHex: string, localHashes: string[], seq: bigint,
): Uint8Array {
  const init = core.call<WasmResponse & { msg_hex: string }>({ op: "rbsr_init", hashes: localHashes });
  if (!init.ok) throw new Error(init.error ?? "rbsr init failed");
  return sealSyncFrame(core, TAG_SYNC_INIT, routeKeyHex, routeId, syncIdHex, DIR_INIT, seq, hexToBytes(init.msg_hex));
}

export class SyncTransferEngine {
  private readonly host: SyncEngineHost;
  private readonly txSeqs = new Map<string, bigint>();
  private readonly rxQueues = new Map<string, Promise<void>>();
  private readonly seenInitNonces = new Set<string>();
  private readonly responders = new Map<number, SyncSession>();

  constructor(host: SyncEngineHost) { this.host = host; }

  nextTxSeq(peerId: number, dir: number): bigint {
    const k = `${peerId}:${dir}`;
    const next = (this.txSeqs.get(k) ?? 0n) + 1n;
    this.txSeqs.set(k, next);
    return next;
  }

  clearResponders(): void {
    for (const s of this.responders.values()) clearTimeout(s.timer);
    this.responders.clear();
  }

  getResponder(peerId: number): SyncSession | undefined { return this.responders.get(peerId); }

  enqueue(peerId: number, bucket: "i" | "r", fn: () => Promise<void>): Promise<void> {
    const key = `${peerId}:${bucket}`;
    const prev = this.rxQueues.get(key) ?? Promise.resolve();
    const next = prev.catch(() => {}).then(fn);
    const tracked = next.finally(() => { if (this.rxQueues.get(key) === tracked) this.rxQueues.delete(key); });
    tracked.catch(() => {});
    this.rxQueues.set(key, tracked);
    return next;
  }

  private isResponderActive(peerId: number, sess: SyncSession): boolean {
    return this.responders.get(peerId) === sess;
  }

  dropResponder(peerId: number, sess: SyncSession): void {
    if (this.responders.get(peerId) === sess) {
      this.responders.delete(peerId);
      clearTimeout(sess.timer);
    }
  }

  private sendFrame(core: WasmCore, peerId: number, tag: number, sess: SyncSession, pt: Uint8Array): void {
    const seq = this.nextTxSeq(peerId, sess.dirOut);
    const frame = sealSyncFrame(core, tag, sess.routeKeyHex, sess.routeIdHex, sess.syncIdHex, sess.dirOut, seq, pt);
    if (!this.host.forward(peerId, frame)) throw new Error("relay not connected");
  }

  private openVerified(core: WasmCore, tag: number, sess: SyncSession, routeId: string, inner: Uint8Array): Uint8Array {
    const opened = openSyncFrame(core, tag, sess.routeKeyHex, routeId, inner);
    if (!opened) throw new Error("sync frame authentication failed");
    if (opened.syncIdHex !== sess.syncIdHex) throw new Error("sync frame session mismatch");
    if (opened.dir !== sess.dirIn || opened.seq <= sess.rxSeq) {
      throw new Error("sync frame replay or direction mismatch");
    }
    sess.rxSeq = opened.seq;
    return opened.plaintext;
  }

  private callRbsrStep(core: WasmCore, hashes: string[], incomingHex: string): RbsrStepResp {
    const req: Record<string, unknown> = {
      op: "rbsr_step", hashes, incoming_hex: incomingHex,
      max_bytes: this.host.rbsrMaxBytes ?? MAX_PUSH_CHUNK_BYTES,
    };
    if (this.host.rbsrMaxRanges !== undefined) req.max_ranges = this.host.rbsrMaxRanges;
    const step = core.call<RbsrStepResp>(req);
    if (!step.ok) throw new Error(step.error ?? "rbsr step failed");
    return step;
  }

  private recordStep(sess: SyncSession, step: RbsrStepResp): void {
    for (const h of step.we_want) sess.weWant.add(h);
    for (const h of step.peer_missing) sess.peerMissing.add(h);
    const defs = step.deferred_ranges ?? [];
    if (step.deferred_count > 0 && defs.length === 0) throw new Error("rbsr step omitted deferred ranges");
    const before = sess.deferredQueue.length;
    if (!step.done && step.next_hex.length > 6) sess.deferredQueue.push(step.next_hex);
    for (const d of defs) if (d.length > 6) sess.deferredQueue.push(d);
    if (!step.done && sess.deferredQueue.length === before) {
      throw new Error("rbsr step incomplete without follow-up");
    }
  }

  async onInit(ev: RelayForwardEvent): Promise<void> {
    try {
      const keyHex = this.host.getRouteKey(ev.srcId);
      if (!keyHex) return;
      const core = await this.host.wasm();
      const opened = openSyncFrame(core, TAG_SYNC_INIT, keyHex, ev.routeIdHex, ev.inner);
      if (!opened || opened.dir !== DIR_INIT || opened.seq === 0n) return;
      if (this.seenInitNonces.has(opened.nonceHex)) return;
      this.seenInitNonces.add(opened.nonceHex);
      if (this.seenInitNonces.size > MAX_INIT_NONCES) {
        const oldest = this.seenInitNonces.values().next().value;
        if (oldest !== undefined) this.seenInitNonces.delete(oldest);
      }
      const prev = this.responders.get(ev.srcId);
      if (prev) clearTimeout(prev.timer);
      const hashes = (await this.host.getLocalHashes?.()) ?? [];
      if (this.host.getRouteKey(ev.srcId) !== keyHex) return;
      let sess!: SyncSession;
      const timer = setTimeout(() => this.dropResponder(ev.srcId, sess), this.host.timeoutMs);
      sess = makeSyncSession(false, keyHex, ev.routeIdHex, opened.syncIdHex, hashes, opened.seq, timer);
      this.responders.set(ev.srcId, sess);
      const step = this.callRbsrStep(core, hashes, bytesToHex(opened.plaintext));
      this.recordStep(sess, step);
      await this.host.onLog?.("sync", `sync_step want=${step.we_want.length} missing=${step.peer_missing.length}`);
      if (!this.isResponderActive(ev.srcId, sess)) return;
      await this.advanceRbsr(core, ev.srcId, sess, false, () => this.isResponderActive(ev.srcId, sess));
    } catch (err) {
      const s = this.responders.get(ev.srcId);
      if (s) this.dropResponder(ev.srcId, s);
      void Promise.resolve().then(() => this.host.onLog?.("error", `sync_init failed: ${toError(err).message}`)).catch(() => {});
    }
  }

  async processMessage(
    ev: RelayForwardEvent, tag: number, sess: SyncSession,
    isActive: () => boolean, onDone: (res: SyncResult) => Promise<void> | void,
  ): Promise<void> {
    const core = await this.host.wasm();
    if (!isActive()) return;
    const pt = this.openVerified(core, tag, sess, ev.routeIdHex, ev.inner);
    if (tag === TAG_SYNC_STEP) await this.handleStep(core, ev.srcId, sess, pt, isActive);
    else if (tag === TAG_SYNC_FETCH) await this.handleFetch(core, ev.srcId, sess, pt, isActive);
    else await this.handlePush(core, ev.srcId, sess, pt, isActive);
    if (!isActive()) return;
    if (
      !sess.rbsrDone || !sess.peerRbsrDone || sess.needPullDone || sess.needPushAck ||
      sess.needReplyAck || sess.waitPeerPush || sess.waitPeerFetch
    ) return;
    this.assertRequestedReceived(sess);
    if (!sess.isInit) this.dropResponder(ev.srcId, sess);
    await onDone({
      weWant: sess.weWant.size, peerMissing: sess.peerMissing.size,
      fetched: sess.fetched, pushed: sess.pushed,
      added: sess.added, updated: sess.updated, skipped: sess.skipped,
      rounds: sess.rounds, transferred: true,
    });
  }

  private async handleStep(
    core: WasmCore, peerId: number, sess: SyncSession, pt: Uint8Array, isActive: () => boolean,
  ): Promise<void> {
    const dec = decodeStep(pt);
    if (!dec) throw new Error("malformed sync step");
    if ((dec.flags & STEP_DONE) !== 0) {
      if (sess.peerRbsrDone) throw new Error("duplicate sync done");
      if (sess.deferredQueue.length > 0) throw new Error("sync incomplete: peer ended with deferred ranges");
      sess.peerRbsrDone = true;
      if ((dec.flags & STEP_WILL_PUSH) !== 0) sess.waitPeerPush = true;
      if ((dec.flags & STEP_WILL_FETCH) !== 0) sess.waitPeerFetch = true;
      if (!sess.rbsrDone) await this.markRbsrDone(core, peerId, sess, isActive);
      return;
    }
    if (sess.rbsrDone) throw new Error("unexpected sync step");
    const peerHasMore = (dec.flags & STEP_HAS_MORE) !== 0;
    if (dec.rbsrHex) {
      this.recordStep(sess, this.callRbsrStep(core, sess.localHashes, dec.rbsrHex));
    } else if (sess.deferredQueue.length === 0) {
      throw new Error("unexpected empty sync step");
    }
    sess.rounds += 1;
    await this.advanceRbsr(core, peerId, sess, peerHasMore, isActive);
  }

  private async advanceRbsr(
    core: WasmCore, peerId: number, sess: SyncSession, peerHasMore: boolean, isActive: () => boolean,
  ): Promise<void> {
    if (sess.deferredQueue.length === 0 && !peerHasMore) {
      return this.markRbsrDone(core, peerId, sess, isActive);
    }
    if (sess.rounds >= MAX_SYNC_ROUNDS) throw new Error("sync incomplete: round limit exceeded");
    const nextHex = sess.deferredQueue.shift() ?? "";
    const flags = sess.deferredQueue.length > 0 ? STEP_HAS_MORE : 0;
    this.sendFrame(core, peerId, TAG_SYNC_STEP, sess, encodeStep(flags, nextHex));
  }

  private async markRbsrDone(
    core: WasmCore, peerId: number, sess: SyncSession, isActive: () => boolean,
  ): Promise<void> {
    sess.rbsrDone = true;
    const flags = STEP_DONE
      | (sess.peerMissing.size > 0 ? STEP_WILL_PUSH : 0)
      | (sess.weWant.size > 0 ? STEP_WILL_FETCH : 0);
    this.sendFrame(core, peerId, TAG_SYNC_STEP, sess, encodeStep(flags, ""));
    const want = Array.from(sess.weWant);
    const missing = Array.from(sess.peerMissing);
    if (want.length > 0) sess.needPullDone = true;
    if (missing.length > 0) sess.needPushAck = true;
    for (let i = 0; i < want.length; i += MAX_FETCH_HASHES) {
      const f = i + MAX_FETCH_HASHES >= want.length ? FETCH_FINAL : 0;
      const batch = want.slice(i, i + MAX_FETCH_HASHES);
      for (const h of batch) sess.requestedHashes.add(h);
      this.sendFrame(core, peerId, TAG_SYNC_FETCH, sess, encodeFetch(f, batch));
    }
    for (let i = 0; i < missing.length; i += MAX_FETCH_HASHES) {
      const isLast = i + MAX_FETCH_HASHES >= missing.length;
      const records = this.host.exportRecords ? await this.host.exportRecords(missing.slice(i, i + MAX_FETCH_HASHES)) : [];
      if (!isActive()) return;
      for (const ch of packPushChunks(records, false, isLast)) this.sendFrame(core, peerId, TAG_SYNC_PUSH, sess, ch);
      sess.pushed += records.length;
    }
  }

  private async handleFetch(
    core: WasmCore, peerId: number, sess: SyncSession, pt: Uint8Array, isActive: () => boolean,
  ): Promise<void> {
    const dec = decodeFetch(pt);
    if (!dec) throw new Error("malformed sync fetch");
    for (const h of dec.hashes) sess.peerMissing.add(h);
    const isFinal = (dec.flags & FETCH_FINAL) !== 0;
    const records = dec.hashes.length > 0 && this.host.exportRecords ? await this.host.exportRecords(dec.hashes) : [];
    if (!isActive()) return;
    for (const ch of packPushChunks(records, true, isFinal)) this.sendFrame(core, peerId, TAG_SYNC_PUSH, sess, ch);
    sess.pushed += records.length;
    if (isFinal) { sess.waitPeerFetch = false; sess.needReplyAck = true; }
  }

  private async handlePush(
    core: WasmCore, peerId: number, sess: SyncSession, pt: Uint8Array, isActive: () => boolean,
  ): Promise<void> {
    const dec = decodePush(pt);
    if (!dec) throw new Error("malformed sync push");
    const isReply = (dec.flags & PUSH_STREAM_REPLY) !== 0;
    if ((dec.flags & PUSH_ACK) !== 0) {
      if (isReply) sess.needReplyAck = false; else sess.needPushAck = false;
      return;
    }
    if (dec.records.length > 0) {
      if (!isReply) for (const r of dec.records) sess.weWant.add(r.hash_hex);
      sess.fetched += dec.records.length;
      if (this.host.importRecords) {
        const imp = await this.host.importRecords(dec.records);
        if (!isActive()) return;
        sess.added += imp.added;
        sess.updated += imp.updated;
        sess.skipped += imp.skipped;
      }
      for (const r of dec.records) sess.receivedHashes.add(r.hash_hex);
    }
    if ((dec.flags & PUSH_FINAL) !== 0) {
      if (isReply) {
        this.assertRequestedReceived(sess);
        sess.needPullDone = false;
      } else {
        sess.waitPeerPush = false;
      }
      this.sendFrame(core, peerId, TAG_SYNC_PUSH, sess, encodePushAck(isReply));
    }
  }

  private assertRequestedReceived(sess: SyncSession): void {
    let missing = 0;
    for (const h of sess.requestedHashes) if (!sess.receivedHashes.has(h)) missing += 1;
    if (missing > 0) throw new Error(`sync incomplete: missing ${missing} requested record(s)`);
  }
}