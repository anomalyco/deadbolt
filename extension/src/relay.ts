/// Standalone WebSocket relay client supporting binary relay framing
/// (`0x31` RelayReg, `0x32` RelayPeers, `0x30` RelayFwd, `0x54` THROTTLE, Close `4029`),
/// a 20 s heartbeat timer while OPEN, and alarm-driven wake/reconnect backoff.

import type { ActivityEntry } from "./storage";
import { bytesToHex, hexToBytes, type WasmResponse } from "./wasm";
import {
  HEARTBEAT_INTERVAL_MS, MAX_BACKOFF_MS, MIN_BACKOFF_MS, PING_ALARM, PING_INTERVAL_MINUTES,
  RECONNECT_ALARM, RELAY_FWD_HDR_LEN, RELAY_REG_LEN, TAG_RELAY_FWD, TAG_RELAY_PEERS,
  TAG_RELAY_REG, TAG_THROTTLE, WS_CLOSE_THROTTLE, formatPeerId, isValidRelayUrl,
  type IntervalHandle, type RelayForwardEvent, type RelayStatus, type RelayTransport, type WasmCore,
} from "./types";

export function encodeRelayReg(routeIdHex: string, peerId: number): Uint8Array<ArrayBuffer> {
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
  const peers: number[] = [];
  for (let i = 0; i < count; i += 1) peers.push(dv.getUint32(6 + i * 4, true));
  return { selfId: dv.getUint32(1, true), peers };
}

export function encodeRelayFwd(routeIdHex: string, dstId: number, inner: Uint8Array, srcId = 0): Uint8Array<ArrayBuffer> {
  const route = hexToBytes(routeIdHex);
  if (route.length !== 32) throw new Error("routeId must be 32 bytes");
  const out = new Uint8Array(RELAY_FWD_HDR_LEN + inner.length);
  out[0] = TAG_RELAY_FWD;
  out.set(route, 1);
  const dv = new DataView(out.buffer);
  dv.setUint32(33, dstId >>> 0, true);
  dv.setUint32(37, srcId >>> 0, true);
  out.set(inner, RELAY_FWD_HDR_LEN);
  return out;
}

export function decodeRelayFwd(bytes: Uint8Array): RelayForwardEvent | null {
  if (bytes.length <= RELAY_FWD_HDR_LEN || bytes[0] !== TAG_RELAY_FWD) return null;
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const dstId = dv.getUint32(33, true);
  const srcId = dv.getUint32(37, true);
  return {
    routeIdHex: bytesToHex(bytes.subarray(1, 33)),
    dstId,
    srcId,
    srcPeerHex: formatPeerId(srcId),
    inner: bytes.subarray(RELAY_FWD_HDR_LEN),
    rawLen: bytes.length,
  };
}

export interface RelayClientDeps {
  wasm: () => Promise<WasmCore>;
  createSocket: (url: string) => WebSocket;
  scheduleAlarm: (name: string, info: { delayInMinutes?: number; periodInMinutes?: number }) => void;
  clearAlarm: (name: string) => void;
  setInterval: (fn: () => void, ms: number) => IntervalHandle;
  clearInterval: (id: IntervalHandle) => void;
  now: () => number;
  onLog: (kind: ActivityEntry["kind"], detail: string) => void;
  onForward?: (ev: RelayForwardEvent) => void | Promise<void>;
}

export class RelayClient implements RelayTransport {
  private readonly deps: RelayClientDeps;
  private onForwardHandler?: (ev: RelayForwardEvent) => void | Promise<void>;
  private ws: WebSocket | null = null;
  private heartbeatTimer: IntervalHandle | null = null;
  private status: RelayStatus = "disconnected";
  private activeRouteHex: string | null = null;
  private selfPeerId = 0;
  private peers: number[] = [];
  private throttledUntil = 0;
  private backoffMs = MIN_BACKOFF_MS;
  private lastError: string | null = null;
  private manualDisconnect = false;

  constructor(deps: RelayClientDeps) {
    this.deps = deps;
    this.onForwardHandler = deps.onForward;
  }

  setForwardHandler(fn: (ev: RelayForwardEvent) => void | Promise<void>): void { this.onForwardHandler = fn; }
  getStatus(): RelayStatus { return this.status; }
  getSelfPeerId(): number { return this.selfPeerId; }
  getPeers(): number[] { return [...this.peers]; }
  getActiveRouteHex(): string | null { return this.activeRouteHex; }
  getThrottledUntil(): number { return this.throttledUntil; }
  getLastError(): string | null { return this.lastError; }
  clearError(): void { this.lastError = null; }
  isOpen(): boolean { return this.ws !== null && this.ws.readyState === 1; }

  connect(url: string, routeIdHex: string): void {
    if (!isValidRelayUrl(url) || !url || routeIdHex.length !== 64) return;
    this.manualDisconnect = false;
    this.activeRouteHex = routeIdHex;

    const remaining = this.throttledUntil - this.deps.now();
    if (remaining > 0) {
      this.status = "throttled";
      this.deps.scheduleAlarm(RECONNECT_ALARM, { delayInMinutes: Math.max(remaining / 60_000, 0.05) });
      return;
    }

    this.stopHeartbeat();
    this.closeSocket("reconnecting");
    this.status = "connecting";

    let sock: WebSocket;
    try {
      sock = this.deps.createSocket(url);
    } catch (err) {
      this.status = "disconnected";
      this.lastError = err instanceof Error ? err.message : String(err);
      return;
    }
    sock.binaryType = "arraybuffer";
    this.ws = sock;

    sock.addEventListener("open", () => {
      if (this.ws !== sock) return;
      this.status = "connected";
      this.backoffMs = MIN_BACKOFF_MS;
      this.throttledUntil = 0;
      this.lastError = null;
      this.sendRegister();
      this.startHeartbeat();
      this.deps.scheduleAlarm(PING_ALARM, { periodInMinutes: PING_INTERVAL_MINUTES });
      this.deps.onLog("relay", "Connected to relay");
    });

    sock.addEventListener("message", (ev) => {
      if (this.ws !== sock) return;
      void Promise.resolve()
        .then(() => this.onMessage(ev.data))
        .catch((err) => this.reportHandlerError(err));
    });

    sock.addEventListener("close", (ev) => {
      if (this.ws !== sock) return;
      this.ws = null;
      this.stopHeartbeat();
      this.deps.clearAlarm(PING_ALARM);
      this.peers = [];
      if (this.manualDisconnect) {
        this.status = "disconnected";
        return;
      }
      if (ev.code === WS_CLOSE_THROTTLE) {
        const waitMs = Math.max(this.throttledUntil - this.deps.now(), this.backoffMs);
        this.throttledUntil = this.deps.now() + waitMs;
        this.backoffMs = Math.min(this.backoffMs * 2, MAX_BACKOFF_MS);
        this.status = "throttled";
        this.lastError = ev.reason || "relay throttled (4029)";
        this.deps.scheduleAlarm(RECONNECT_ALARM, { delayInMinutes: Math.max(waitMs / 60_000, 0.05) });
        this.deps.onLog("throttle", `Close 4029: retry in ${waitMs}ms`);
        return;
      }
      this.status = "disconnected";
      this.lastError = ev.reason || `closed (${ev.code})`;
      this.deps.scheduleAlarm(RECONNECT_ALARM, { delayInMinutes: Math.max(this.backoffMs / 60_000, 0.05) });
      this.backoffMs = Math.min(this.backoffMs * 2, MAX_BACKOFF_MS);
    });

    sock.addEventListener("error", () => {
      if (this.ws !== sock) return;
      this.stopHeartbeat();
      this.lastError = "relay socket error";
    });
  }

  disconnect(manual: boolean): void {
    this.manualDisconnect = manual;
    this.stopHeartbeat();
    this.deps.clearAlarm(PING_ALARM);
    this.deps.clearAlarm(RECONNECT_ALARM);
    this.closeSocket("closed");
    this.status = "disconnected";
    this.peers = [];
    this.selfPeerId = 0;
  }

  forward(peerId: number, inner: Uint8Array): boolean {
    if (!this.isOpen() || !this.activeRouteHex) return false;
    this.ws!.send(encodeRelayFwd(this.activeRouteHex, peerId, inner, 0));
    return true;
  }

  async onAlarm(name: string, getRelayUrl: () => Promise<string>): Promise<void> {
    if (this.manualDisconnect || !this.activeRouteHex) return;
    // Packaged MV3 alarm (30 s min) is used solely for wake/reconnect recovery.
    if (name === PING_ALARM && this.isOpen()) return;
    if (name === PING_ALARM || name === RECONNECT_ALARM) {
      const url = await getRelayUrl();
      if (url) this.connect(url, this.activeRouteHex);
    }
  }

  private closeSocket(reason: string): void {
    if (!this.ws) return;
    const sock = this.ws;
    this.ws = null;
    try { sock.close(1000, reason); } catch { /* ignore close errors on stale sockets */ }
  }

  private startHeartbeat(): void {
    this.stopHeartbeat();
    this.heartbeatTimer = this.deps.setInterval(() => {
      if (this.isOpen()) this.sendRegister();
      else this.stopHeartbeat();
    }, HEARTBEAT_INTERVAL_MS);
  }

  private stopHeartbeat(): void {
    if (this.heartbeatTimer !== null) {
      this.deps.clearInterval(this.heartbeatTimer);
      this.heartbeatTimer = null;
    }
  }

  private sendRegister(): void {
    if (!this.isOpen() || !this.activeRouteHex) return;
    this.ws!.send(encodeRelayReg(this.activeRouteHex, this.selfPeerId));
  }

  private async onMessage(data: unknown): Promise<void> {
    if (!(data instanceof ArrayBuffer)) return;
    const bytes = new Uint8Array(data);
    if (bytes.length === 0) return;
    const tag = bytes[0];
    if (tag === TAG_THROTTLE) {
      try {
        const core = await this.deps.wasm();
        const dec = core.call<WasmResponse & { retry_after_ms: number; reason: string }>({
          op: "ws_throttle_decode",
          payload_hex: bytesToHex(bytes),
        });
        if (dec.ok) {
          const waitMs = Math.min(Math.max(dec.retry_after_ms, 0), MAX_BACKOFF_MS);
          this.throttledUntil = this.deps.now() + waitMs;
          this.status = "throttled";
          this.lastError = `throttled: ${dec.reason}`;
          this.deps.onLog("throttle", `THROTTLE ${waitMs}ms (${dec.reason})`);
        }
      } catch {
        this.deps.onLog("throttle", "Received undecodable THROTTLE frame");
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
      this.deps.onLog("relay", `Received relay frame (${bytes.length} B)`);
      const fwd = decodeRelayFwd(bytes);
      const handler = this.onForwardHandler;
      if (fwd && handler) {
        await Promise.resolve()
          .then(() => handler(fwd))
          .catch((err) => this.reportHandlerError(err));
      }
    }
  }

  private reportHandlerError(err: unknown): void {
    const msg = err instanceof Error ? err.message : String(err);
    this.lastError = msg;
    try {
      const res: unknown = this.deps.onLog("error", `relay handler error: ${msg}`);
      if (res && typeof (res as PromiseLike<unknown>).then === "function") {
        void (res as PromiseLike<unknown>).then(undefined, () => {});
      }
    } catch {
      // never let logging throw inside an error path
    }
  }
}