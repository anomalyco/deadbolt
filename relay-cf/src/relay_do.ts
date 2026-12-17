/// Stateless-at-rest WebSocket signaling and single-destination fallback relay.
/// Speaks Blood's binary relay framing (`0x31` RelayReg, `0x30` RelayFwd,
/// `0x32` RelayPeers) with zero SQLite/R2 writes and no unsolicited JSON frames.

import {
  ROUTE_ID_RE,
  TAG_RELAY_FWD,
  TAG_RELAY_PEERS,
  TAG_RELAY_REG,
  WS_CLOSE_NORMAL,
  WS_CLOSE_POLICY,
  WS_CLOSE_TOO_BIG,
  WS_CLOSE_UNSUPPORTED,
  WS_MAX_FRAME_PAYLOAD,
  allowToken,
  bytesEqual,
  bytesToHex,
  closeQuiet,
  createWebSocketPair,
  hexToBytes,
  randomBytes,
  readU32LE,
  sendThrottleClose,
  toBytes,
  upgradeResponse,
  utf8Exceeds,
  writeU32LE,
  type HibernatingSocket,
  type RelayStateLike,
  type TokenBucket,
} from "./shared";

export const MAX_PEERS_PER_ROUTE = 8;
export const RELAY_REG_MIN_LEN = 34;
export const RELAY_REG_LEN = 41;
export const RELAY_FWD_HDR_LEN = 41;

const MAX_SHARED_WS_CONNECTIONS = 64;
const RL_BURST = 120;
const RL_RATE_PER_SEC = 60;
const RELAY_PATH_RE = /^\/relay\/([0-9a-f]{64})$/;

interface RelayAttachment {
  routeId: string;
  peerId: number;
  boundRoute: string;
  joinedAt: number;
}

export interface RelayPeersFrame {
  selfId: number;
  peers: number[];
}

export function encodeRelayReg(routeId: Uint8Array, peerId = 0): Uint8Array {
  const out = new Uint8Array(RELAY_REG_LEN);
  out[0] = TAG_RELAY_REG;
  out.set(routeId.subarray(0, 32), 1);
  writeU32LE(out, 33, peerId >>> 0);
  return out;
}

export function encodeRelayFwd(
  routeId: Uint8Array,
  dstId: number,
  srcId: number,
  inner: Uint8Array,
): Uint8Array {
  const out = new Uint8Array(RELAY_FWD_HDR_LEN + inner.length);
  out[0] = TAG_RELAY_FWD;
  out.set(routeId.subarray(0, 32), 1);
  writeU32LE(out, 33, dstId >>> 0);
  writeU32LE(out, 37, srcId >>> 0);
  out.set(inner, RELAY_FWD_HDR_LEN);
  return out;
}

export function encodeRelayPeers(selfId: number, peers: ReadonlyArray<number>): Uint8Array {
  const count = Math.min(peers.length, 255);
  const out = new Uint8Array(6 + count * 4);
  out[0] = TAG_RELAY_PEERS;
  writeU32LE(out, 1, selfId >>> 0);
  out[5] = count;
  for (let i = 0; i < count; i += 1) {
    writeU32LE(out, 6 + i * 4, peers[i]! >>> 0);
  }
  return out;
}

export function decodeRelayPeers(bytes: Uint8Array): RelayPeersFrame | null {
  if (bytes.length < 6 || bytes[0] !== TAG_RELAY_PEERS) return null;
  const count = bytes[5]!;
  if (bytes.length !== 6 + count * 4) return null;
  const selfId = readU32LE(bytes, 1);
  const peers: number[] = [];
  for (let i = 0; i < count; i += 1) {
    peers.push(readU32LE(bytes, 6 + i * 4));
  }
  return { selfId, peers };
}

export class RelayRoomDO {
  private readonly state: RelayStateLike;
  private readonly buckets = new Map<WebSocket, TokenBucket>();

  constructor(state: RelayStateLike, _env: unknown) {
    this.state = state;
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    let boundRoute = "";
    if (url.pathname !== "/ws") {
      const match = RELAY_PATH_RE.exec(url.pathname);
      if (!match) return new Response("not found", { status: 404 });
      boundRoute = match[1]!;
    }
    const upgrade = request.headers.get("Upgrade");
    if (!upgrade || upgrade.toLowerCase() !== "websocket") {
      return new Response("expected websocket upgrade", { status: 426 });
    }

    const cap = boundRoute !== "" ? MAX_PEERS_PER_ROUTE : MAX_SHARED_WS_CONNECTIONS;
    if (this.openSockets().length >= cap) {
      const [client, server] = createWebSocketPair();
      this.state.acceptWebSocket(server);
      sendThrottleClose(server, 1000, boundRoute !== "" ? "route full" : "relay busy");
      return upgradeResponse(client);
    }

    const [client, server] = createWebSocketPair();
    this.state.acceptWebSocket(server);
    if (boundRoute !== "") {
      const pending: RelayAttachment = {
        routeId: "",
        peerId: 0,
        boundRoute,
        joinedAt: Date.now(),
      };
      (server as HibernatingSocket).serializeAttachment(pending);
    }
    return upgradeResponse(client);
  }

  async webSocketMessage(ws: WebSocket, message: string | ArrayBuffer): Promise<void> {
    if (!allowToken(this.buckets, ws, RL_BURST, RL_RATE_PER_SEC)) {
      sendThrottleClose(ws, 1000, "rate limited");
      return;
    }

    if (typeof message === "string") {
      if (utf8Exceeds(message, WS_MAX_FRAME_PAYLOAD)) {
        closeQuiet(ws, WS_CLOSE_TOO_BIG, "message too large");
        return;
      }
      closeQuiet(ws, WS_CLOSE_UNSUPPORTED, "binary frames required");
      return;
    }

    const bytes = toBytes(message);
    if (bytes.byteLength > WS_MAX_FRAME_PAYLOAD) {
      closeQuiet(ws, WS_CLOSE_TOO_BIG, "message too large");
      return;
    }
    if (bytes.byteLength === 0) return;

    const tag = bytes[0];
    if (tag === TAG_RELAY_REG) {
      this.handleRegister(ws, bytes);
    } else if (tag === TAG_RELAY_FWD) {
      this.handleForward(ws, bytes);
    }
  }

  webSocketClose(ws: WebSocket, code: number, reason: string, _wasClean: boolean): void {
    this.buckets.delete(ws);
    const att = this.attachment(ws);
    if (att && att.peerId !== 0 && att.routeId !== "") {
      this.broadcastPeers(att.routeId, ws, ws);
    }
    closeQuiet(ws, code || WS_CLOSE_NORMAL, reason || "closed");
  }

  webSocketError(ws: WebSocket, _error: unknown): void {
    this.buckets.delete(ws);
    const att = this.attachment(ws);
    closeQuiet(ws, 1011, "relay error");
    if (att && att.peerId !== 0 && att.routeId !== "") {
      this.broadcastPeers(att.routeId, ws, ws);
    }
  }

  private handleRegister(ws: WebSocket, bytes: Uint8Array): void {
    if (bytes.length < RELAY_REG_MIN_LEN || bytes.length > RELAY_REG_LEN) {
      closeQuiet(ws, WS_CLOSE_POLICY, "invalid register");
      return;
    }
    const routeHex = bytesToHex(bytes.subarray(1, 33));
    const att = this.attachment(ws);
    if (att && att.boundRoute !== "" && att.boundRoute !== routeHex) {
      closeQuiet(ws, WS_CLOSE_POLICY, "route mismatch");
      return;
    }

    let reqId = 0;
    if (bytes.length === RELAY_REG_LEN) {
      if (readU32LE(bytes, 37) !== 0) {
        closeQuiet(ws, WS_CLOSE_POLICY, "invalid peer_id");
        return;
      }
      reqId = readU32LE(bytes, 33);
    } else if (bytes.length >= 37) {
      reqId = readU32LE(bytes, 33);
    } else {
      reqId = bytes[33]!;
    }

    if (att && att.peerId !== 0) {
      if (att.routeId === routeHex && (reqId === 0 || reqId === att.peerId)) {
        this.sendPeers(ws, att.peerId, this.peerIds(routeHex));
        return;
      }
      closeQuiet(ws, WS_CLOSE_POLICY, "already registered");
      return;
    }

    const peers = this.livePeers(routeHex);
    if (peers.length >= MAX_PEERS_PER_ROUTE) {
      sendThrottleClose(ws, 1000, "route full");
      return;
    }

    let peerId = reqId >>> 0;
    if (peerId !== 0) {
      if (peers.some((peer) => peer.peerId === peerId)) {
        closeQuiet(ws, WS_CLOSE_POLICY, "duplicate peer_id");
        return;
      }
    } else {
      peerId = this.allocatePeerId(peers);
    }

    const next: RelayAttachment = {
      routeId: routeHex,
      peerId,
      boundRoute: att?.boundRoute ?? "",
      joinedAt: Date.now(),
    };
    (ws as HibernatingSocket).serializeAttachment(next);

    this.sendPeers(ws, peerId, this.peerIds(routeHex));
    this.broadcastPeers(routeHex, ws, undefined);
  }

  private handleForward(ws: WebSocket, bytes: Uint8Array): void {
    if (bytes.length <= RELAY_FWD_HDR_LEN) return;
    const att = this.attachment(ws);
    if (!att || att.peerId === 0 || att.routeId === "") return;
    const routeBytes = hexToBytes(att.routeId, 32);
    if (!routeBytes || !bytesEqual(bytes.subarray(1, 33), routeBytes)) return;

    const dstId = readU32LE(bytes, 33);
    if (dstId === 0 || dstId === att.peerId) return;
    const dst = this.findPeer(att.routeId, dstId);
    if (!dst) return;

    const out = new Uint8Array(bytes.length);
    out.set(bytes);
    writeU32LE(out, 37, att.peerId);
    try {
      dst.send(out);
    } catch {
      // Destination closed concurrently.
    }
  }

  private allocatePeerId(peers: ReadonlyArray<{ peerId: number }>): number {
    const used = new Set(peers.map((p) => p.peerId));
    for (let attempt = 0; attempt < 64; attempt += 1) {
      const candidate = readU32LE(randomBytes(4), 0);
      if (candidate !== 0 && !used.has(candidate)) return candidate;
    }
    for (let id = 1; id <= 0xffff_ffff; id += 1) {
      if (!used.has(id)) return id;
    }
    return 1;
  }

  private attachment(ws: WebSocket): RelayAttachment | null {
    try {
      const value = (ws as HibernatingSocket).deserializeAttachment() as Partial<RelayAttachment> | null;
      if (!value) return null;
      const routeId = typeof value.routeId === "string" && (value.routeId === "" || ROUTE_ID_RE.test(value.routeId))
        ? value.routeId
        : null;
      const boundRoute = typeof value.boundRoute === "string" && (value.boundRoute === "" || ROUTE_ID_RE.test(value.boundRoute))
        ? value.boundRoute
        : "";
      const peerId = typeof value.peerId === "number" && Number.isInteger(value.peerId) && value.peerId >= 0 && value.peerId <= 0xffff_ffff
        ? value.peerId
        : null;
      if (routeId === null || peerId === null) return null;
      return { routeId, peerId, boundRoute, joinedAt: typeof value.joinedAt === "number" ? value.joinedAt : 0 };
    } catch {
      return null;
    }
  }

  private openSockets(): WebSocket[] {
    return this.state.getWebSockets().filter((ws) => ws.readyState === 1);
  }

  private livePeers(routeId: string): Array<{ ws: WebSocket; peerId: number }> {
    const out: Array<{ ws: WebSocket; peerId: number }> = [];
    for (const raw of this.openSockets()) {
      const att = this.attachment(raw);
      if (!att || att.peerId === 0 || att.routeId !== routeId) continue;
      out.push({ ws: raw, peerId: att.peerId });
    }
    return out;
  }

  private peerIds(routeId: string, excludeFromList?: WebSocket): number[] {
    const out: number[] = [];
    for (const peer of this.livePeers(routeId)) {
      if (excludeFromList && peer.ws === excludeFromList) continue;
      out.push(peer.peerId);
    }
    return out;
  }

  private findPeer(routeId: string, dstId: number): WebSocket | null {
    for (const peer of this.livePeers(routeId)) {
      if (peer.peerId === dstId) return peer.ws;
    }
    return null;
  }

  private sendPeers(ws: WebSocket, selfId: number, peers: ReadonlyArray<number>): void {
    try {
      ws.send(encodeRelayPeers(selfId, peers));
    } catch {
      // Socket closed; cleanup runs in webSocketClose.
    }
  }

  private broadcastPeers(
    routeId: string,
    excludeRecipient?: WebSocket,
    excludeFromList?: WebSocket,
  ): void {
    const peers = this.peerIds(routeId, excludeFromList);
    for (const peer of this.livePeers(routeId)) {
      if (excludeRecipient && peer.ws === excludeRecipient) continue;
      this.sendPeers(peer.ws, peer.peerId, peers);
    }
  }
}
